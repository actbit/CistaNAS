using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using CistaNAS.Client.Api;
using CistaNAS.Mobile.Core.Abstractions;
using CistaNAS.Mobile.Core.Services;
using CistaNAS.Mobile.Core.ViewModels;

namespace CistaNAS.Tests;

#region テスト用フェイク (プラットフォーム実装の代替)

/// <summary>メモリ内 IAppSettings。</summary>
internal sealed class MemoryAppSettings : IAppSettings
{
    public string? ServerUrl { get; set; }
    public string? ServerProfilesJson { get; set; }
    public string? PreviewLimitsJson { get; set; }
    public string? Username { get; set; }
    public int SaveCount { get; private set; }
    public void Save() => SaveCount++;
}

/// <summary>メモリ内 ISecureKeyStore (ECDH 秘密鍵の保存先)。</summary>
internal sealed class MemorySecureKeyStore : ISecureKeyStore
{
    private readonly ConcurrentDictionary<string, byte[]> _store = new();
    public byte[]? Load(string name) => _store.TryGetValue(name, out var v) ? v : null;
    public void Save(string name, byte[] plaintext) => _store[name] = plaintext;
    public void Delete(string name) => _store.TryRemove(name, out _);
    public bool Exists(string name) => _store.ContainsKey(name);
    /// <summary>保存済みキー名の一覧（秘密鍵非永続化テスト用）。</summary>
    public IReadOnlyCollection<string> Keys => [.. _store.Keys];
}

/// <summary>同一プロセス内の読み取り元を受け取るViewer。</summary>
internal sealed class RecordingFileViewer : IFileViewerLauncher
{
    public List<ReadOnlyFileContent> Launched { get; } = [];
    public Task<bool> LaunchAsync(ReadOnlyFileContent content)
    {
        Launched.Add(content);
        return Task.FromResult(true);
    }
    public void Clear() { foreach (var content in Launched) content.Dispose(); Launched.Clear(); }
}

#endregion

#if !CISTANAS_ANDROID_RECIPIENT_HOST
/// <summary>
/// モバイルアプリ (CistaNAS.Mobile.Core) の Aspire E2E テスト。
/// 実際の CistaNAS.Web に対し、Android アプリと同一の ViewModel / サービス群を駆動して
/// オンボーディング → ログイン → ボリューム作成 → マウント → 転送 → 閲覧までを検証する。
/// </summary>
[Collection("Aspire")]
public class MobileAppE2ETests(AspireFixture fixture)
{
    private const string VolumePassword = "mobile-pw-1234";

    /// <summary>テスト用 AppServices を構築し、Aspire の webfrontend へ接続済みにする。</summary>
    private AppServices CreateApp()
    {
        // The Aspire-owned disposable loopback cert is deliberately not globally
        // trusted. Capture its exact certificate on the ordinary test connection;
        // the separate V8 capability probe must use that same origin and pin,
        // not an unconditional certificate bypass or a fake capability response.
        Uri origin = fixture.Http.BaseAddress!;
        Assert.True(origin.IsLoopback && origin.Scheme == Uri.UriSchemeHttps);
        string? certificateSha = null;
        bool SameOrigin(HttpRequestMessage request) => request.RequestUri is { } uri
            && uri.Scheme == origin.Scheme && uri.Authority == origin.Authority;
        var handler = new HttpClientHandler
        {
            AllowAutoRedirect = false, UseCookies = false,
            ServerCertificateCustomValidationCallback = (request, certificate, _, _) =>
            {
                if (!SameOrigin(request) || certificate is null) return false;
                string sha = certificate.GetCertHashString(HashAlgorithmName.SHA256);
                string pinned = Interlocked.CompareExchange(ref certificateSha, sha, null) ?? sha;
                return StringComparer.Ordinal.Equals(pinned, sha);
            }
        };
        var app = new AppServices(
            new MemorySecureKeyStore(), new MemoryAppSettings(),
            new RecordingFileViewer(), handler);
        app.Session.SmokeV8HandlerFactory = () => new HttpClientHandler
        {
            AllowAutoRedirect = false, UseCookies = false,
            ServerCertificateCustomValidationCallback = (request, certificate, _, _) =>
                SameOrigin(request) && certificate is not null && Volatile.Read(ref certificateSha) is { } pinned
                && StringComparer.Ordinal.Equals(pinned, certificate.GetCertHashString(HashAlgorithmName.SHA256))
        };
        app.Session.ConfigureServer(origin.ToString());
        return app;
    }

    /// <summary>RunBusyAsync は async void からも同期開始されるため、IsBusy が下がるまで待てばよい。</summary>
    private static async Task WaitIdleAsync(BusyViewModelBase vm, string context, int timeoutMs = 30_000)
    {
        var sw = Stopwatch.StartNew();
        while (vm.IsBusy)
        {
            if (sw.ElapsedMilliseconds > timeoutMs)
                Assert.Fail($"{context}: {timeoutMs}ms 以内に完了しませんでした。Error={vm.Error}");
            await Task.Delay(50);
        }
        Assert.Null(vm.Error);
    }

    /// <summary>前画面へ戻り、戻り先の OnNavigatedTo 自動再ロードの完了を待つ。</summary>
    private static async Task<T> GoBackAsync<T>(AppServices app, string context) where T : BusyViewModelBase
    {
        Assert.True(app.Navigation.GoBack());
        var vm = Assert.IsAssignableFrom<T>(app.Navigation.Current);
        await WaitIdleAsync(vm, context);
        return vm;
    }

    /// <summary>Connect → Login までを実行し、VolumesViewModel へ遷移させる。</summary>
    private async Task<VolumesViewModel> LoginAsync(AppServices app)
    {
        var connect = new ConnectViewModel(app) { ServerUrl = fixture.Http.BaseAddress!.ToString() };
        app.Navigation.NavigateTo(connect);
        await connect.ConnectCommand.ExecuteAsync(null);
        Assert.Null(connect.Error);
        var login = Assert.IsAssignableFrom<LoginViewModel>(app.Navigation.Current);

        login.Username = AspireFixture.Username;
        login.Password = AspireFixture.Password;
        await login.LoginCommand.ExecuteAsync(null);
        Assert.Null(login.Error);

        var volumes = Assert.IsAssignableFrom<VolumesViewModel>(app.Navigation.Current);
        await WaitIdleAsync(volumes, "ボリューム一覧の初回ロード");
        // List loading and the optional HTTPS profile probe are independent.
        // Use the real refresh path if creation is not yet enabled, as a user
        // would; do not set the resolved/profile flags directly in the test.
        if (!volumes.V8CreationProfileResolved)
            await volumes.RefreshCommand.ExecuteAsync(null);
        await WaitIdleAsync(volumes, "ボリューム作成方式の確認");
        Assert.True(volumes.V8CreationProfileResolved, "Legacy creation requires a confirmed serving profile.");
        Assert.False(volumes.IsV8DefaultCreation);
        Assert.False(volumes.IsV8LimitedControlPlane);
        return volumes;
    }

    [Fact]
    public async Task PersonalE2ee_UnmountedRetryAfterWrongPasswordReadsOriginalFile()
    {
        using var first = CreateApp();
        var volumes = await LoginAsync(first);
        string name = $"m-remount-{Guid.NewGuid():N}";
        volumes.CreateLegacyVolumeCommand.Execute(null);
        var create = Assert.IsAssignableFrom<CreateVolumeViewModel>(first.Navigation.Current);
        create.VolumeName = name;
        create.Password = VolumePassword;
        create.PasswordConfirm = VolumePassword;
        create.IsE2ee = true;
        await create.CreateCommand.ExecuteAsync(null);
        Assert.Null(create.Error);
        await WaitIdleAsync(volumes, "created-personal-volume");

        var created = Assert.Single(volumes.Volumes, item => item.Name == name);
        volumes.OpenVolumeCommand.Execute(created);
        volumes.MountPassword = VolumePassword;
        await volumes.ConfirmMountCommand.ExecuteAsync(null);
        Assert.Null(volumes.Error);
        await WaitIdleAsync(Assert.IsType<FileBrowserViewModel>(first.Navigation.Current), "initial-files");
        string expected = new('x', 4097);
        byte[] bytes = Encoding.UTF8.GetBytes(expected);
        using (var input = new MemoryStream(bytes))
            await first.Transfer.UploadAsync(name, "remount.txt", input, bytes.Length);

        // An explicit server lock gives the same unmounted state (without
        // restarting the shared test host for all test classes).
        await first.Session.Api.LockVolumeAsync(name);
        var existingView = await GoBackAsync<VolumesViewModel>(first, "reload-unmounted-volume");
        var cachedKeyVolume = Assert.Single(existingView.Volumes, item => item.Name == name);
        Assert.False(cachedKeyVolume.IsMounted);
        Assert.True(first.E2ee.HasKey(name));
        existingView.OpenVolumeCommand.Execute(cachedKeyVolume);
        Assert.True(existingView.IsMountPromptVisible);
        existingView.CancelMountCommand.Execute(null);

        using var second = CreateApp();
        var fresh = await LoginAsync(second);
        var unmounted = Assert.Single(fresh.Volumes, item => item.Name == name);
        Assert.False(unmounted.IsMounted);
        fresh.OpenVolumeCommand.Execute(unmounted);
        fresh.MountPassword = "deliberately-wrong-test-password";
        await fresh.ConfirmMountCommand.ExecuteAsync(null);
        Assert.NotNull(fresh.Error);
        Assert.False(second.E2ee.HasKey(name));
        Assert.True(fresh.IsMountPromptVisible);
        Assert.Same(fresh, second.Navigation.Current);

        fresh.MountPassword = VolumePassword;
        await fresh.ConfirmMountCommand.ExecuteAsync(null);
        Assert.Null(fresh.Error);
        Assert.True(second.E2ee.HasKey(name));
        var browser = Assert.IsAssignableFrom<FileBrowserViewModel>(second.Navigation.Current);
        await WaitIdleAsync(browser, "remounted-files");
        var file = Assert.Single(browser.Items, item => item.Name == "remount.txt");
        browser.OpenItemCommand.Execute(file);
        var reader = Assert.IsAssignableFrom<TextViewerViewModel>(second.Navigation.Current);
        await WaitIdleAsync(reader, "decrypt-after-remount");
        Assert.Equal(expected, reader.Content);
    }

    [Fact]
    public async Task Onboarding_E2eeVolume_FullFlow()
    {
        using AppServices app = CreateApp();

        // --- オンボーディング: 接続 → ログイン ---
        VolumesViewModel volumes = await LoginAsync(app);
        Assert.Equal(AspireFixture.Username, app.Settings.Username);

        // --- E2EE ボリューム作成 ---
        volumes.CreateLegacyVolumeCommand.Execute(null);
        var create = Assert.IsAssignableFrom<CreateVolumeViewModel>(app.Navigation.Current);
        string volName = $"m-e2ee-{Guid.NewGuid():N}";
        create.VolumeName = volName;
        create.Password = VolumePassword;
        create.PasswordConfirm = VolumePassword;
        create.IsE2ee = true;
        await create.CreateCommand.ExecuteAsync(null);
        Assert.Null(create.Error);
        Assert.IsAssignableFrom<VolumesViewModel>(app.Navigation.Current); // 作成後は一覧へ戻る

        // --- 一覧に現れることを確認 (GoBack で開始された自動再ロードの完了を待ってから再読込) ---
        await WaitIdleAsync(volumes, "一覧の自動再ロード");
        await volumes.RefreshCommand.ExecuteAsync(null);
        await WaitIdleAsync(volumes, "一覧の再読込");
        VolumeListItem created = Assert.Single(volumes.Volumes, v => v.Name == volName);
        Assert.Equal("e2ee", created.EncryptionMode, ignoreCase: true);

        // --- マウント (wrapped key をローカルでアンラップ) ---
        volumes.OpenVolumeCommand.Execute(created);
        Assert.True(volumes.IsMountPromptVisible, "E2EE ボリュームは初回マウント時パスワード入力を求める");
        volumes.MountPassword = VolumePassword;
        await volumes.ConfirmMountCommand.ExecuteAsync(null);
        Assert.Null(volumes.Error);
        var browser = Assert.IsAssignableFrom<FileBrowserViewModel>(app.Navigation.Current);
        Assert.True(browser.IsE2ee);
        await WaitIdleAsync(browser, "ブラウザ初回ロード");

        // --- 画像ファイルをアップロード (チャンク分割されるサイズ) ---
        byte[] imageBytes = RandomNumberGenerator.GetBytes(1_500_000); // 既定チャンク 1MB → 2 チャンク
        using (var ms = new MemoryStream(imageBytes))
        {
            (string fileId, int chunkCount) = await app.Transfer.UploadAsync(volName, "photo.png", ms, imageBytes.Length);
            Assert.Equal(2, chunkCount);
            Assert.False(string.IsNullOrEmpty(fileId));
        }

        // --- 一覧に復号した名前で表示される ---
        await browser.RefreshCommand.ExecuteAsync(null);
        Assert.Null(browser.Error);
        FileItem item = Assert.Single(browser.Items, i => !i.IsFolder);
        Assert.Equal("photo.png", item.Name);
        Assert.Equal(FileCategory.Image, item.Category);

        // --- 画像ビューアで復号表示 ---
        browser.OpenItemCommand.Execute(item);
        var viewer = Assert.IsAssignableFrom<ImageViewerViewModel>(app.Navigation.Current);
        await WaitIdleAsync(viewer, "画像の復号");
        Assert.Equal(imageBytes, viewer.ImageData);

        // --- テキストファイルもアプリ内表示できる ---
        const string textContent = "モバイル E2E テスト — 日本語テキスト\n2 行目";
        byte[] textBytes = Encoding.UTF8.GetBytes(textContent);
        using (var ms = new MemoryStream(textBytes))
            await app.Transfer.UploadAsync(volName, "ノート.txt", ms, textBytes.Length);
        Assert.True(app.Navigation.GoBack()); // 画像ビューア → ブラウザ
        await WaitIdleAsync(browser, "ブラウザの自動再ロード");
        await browser.RefreshCommand.ExecuteAsync(null);
        await WaitIdleAsync(browser, "一覧の再読込");
        FileItem textItem = Assert.Single(browser.Items, i => i.Name == "ノート.txt");
        browser.OpenItemCommand.Execute(textItem);
        var textViewer = Assert.IsAssignableFrom<TextViewerViewModel>(app.Navigation.Current);
        await WaitIdleAsync(textViewer, "テキストの復号");
        Assert.Equal(textContent, textViewer.Content);

        // --- 動画は必要範囲だけをRAM上で復号する組み込みViewer ---
        byte[] videoBytes = RandomNumberGenerator.GetBytes(200_000);
        using (var ms = new MemoryStream(videoBytes))
            await app.Transfer.UploadAsync(volName, "clip.mp4", ms, videoBytes.Length);
        Assert.True(app.Navigation.GoBack());
        await WaitIdleAsync(browser, "ブラウザの自動再ロード");
        await browser.RefreshCommand.ExecuteAsync(null);
        await WaitIdleAsync(browser, "一覧の再読込");
        FileItem videoItem = Assert.Single(browser.Items, i => i.Name == "clip.mp4");
        browser.OpenItemCommand.Execute(videoItem);
        var streamingViewer = Assert.IsAssignableFrom<StreamingViewerViewModel>(app.Navigation.Current);
        await WaitIdleAsync(streamingViewer, "動画のストリーミング準備");
        var launched = Assert.Single(((RecordingFileViewer)app.Viewer).Launched);
        Assert.Equal("video/mp4", launched.MimeType);
        byte[] actual = new byte[videoBytes.Length];
        int position = 0;
        while (position < actual.Length)
            position += await launched.ReadAsync(position, actual.AsMemory(position));
        Assert.Equal(videoBytes, actual);
    }

    [Fact]
    public async Task ServerEncryptedVolume_FolderTree_BrowseAndDownload()
    {
        using AppServices app = CreateApp();
        VolumesViewModel volumes = await LoginAsync(app);

        // --- サーバー側暗号化ボリューム作成 ---
        volumes.CreateLegacyVolumeCommand.Execute(null);
        var create = (CreateVolumeViewModel)app.Navigation.Current!;
        string volName = $"m-server-{Guid.NewGuid():N}";
        create.VolumeName = volName;
        create.Password = VolumePassword;
        create.PasswordConfirm = VolumePassword;
        create.IsE2ee = false;
        await create.CreateCommand.ExecuteAsync(null);
        Assert.Null(create.Error);

        await WaitIdleAsync(volumes, "一覧の自動再ロード");
        await volumes.RefreshCommand.ExecuteAsync(null);
        await WaitIdleAsync(volumes, "一覧の再読込");
        VolumeListItem created = Assert.Single(volumes.Volumes, v => v.Name == volName);

        // --- パスワードでマウント (作成直後はサーバーが自動マウント済みなのでプロンプトは出ないこともある) ---
        volumes.OpenVolumeCommand.Execute(created);
        if (volumes.IsMountPromptVisible)
        {
            volumes.MountPassword = VolumePassword;
            await volumes.ConfirmMountCommand.ExecuteAsync(null);
            Assert.Null(volumes.Error);
        }
        var browser = Assert.IsAssignableFrom<FileBrowserViewModel>(app.Navigation.Current);
        Assert.False(browser.IsE2ee);
        await WaitIdleAsync(browser, "ブラウザ初回ロード");

        // --- サーバー API でフォルダ付きファイルをアップロード ---
        byte[] mdBytes = Encoding.UTF8.GetBytes("# サーバー暗号化ボリューム\n中身です。");
        byte[] pngBytes = RandomNumberGenerator.GetBytes(3000);
        await CistaNasApiClientFiles.UploadFileAsync(app.Session.Api, volName, "docs/readme.md", mdBytes);
        await CistaNasApiClientFiles.UploadFileAsync(app.Session.Api, volName, "pics/icon.png", pngBytes);

        await browser.RefreshCommand.ExecuteAsync(null);
        Assert.Null(browser.Error);
        Assert.Equal(2, browser.Items.Count);
        Assert.All(browser.Items, i => Assert.True(i.IsFolder));
        Assert.Equal(new[] { "docs", "pics" }, browser.Items.Select(i => i.Name).OrderBy(n => n));

        // --- フォルダ移動 → ファイル表示 ---
        browser.OpenItemCommand.Execute(browser.Items.Single(i => i.Name == "docs"));
        Assert.Equal("docs", browser.CurrentPath);
        FileItem md = Assert.Single(browser.Items, i => i.Name == "readme.md");

        // --- テキストビューア ---
        browser.OpenItemCommand.Execute(md);
        var textViewer = Assert.IsAssignableFrom<TextViewerViewModel>(app.Navigation.Current);
        await WaitIdleAsync(textViewer, "テキストのダウンロード");
        Assert.Equal(Encoding.UTF8.GetString(mdBytes), textViewer.Content);

        // --- 戻って別フォルダの画像 ---
        Assert.True(app.Navigation.GoBack());
        await WaitIdleAsync(browser, "戻ったフォルダの自動再ロード");
        Assert.Equal("docs", browser.CurrentPath);
        browser.GoUpCommand.Execute(null);
        Assert.Equal("", browser.CurrentPath);
        browser.OpenItemCommand.Execute(browser.Items.Single(i => i.Name == "pics"));
        browser.OpenItemCommand.Execute(browser.Items.Single(i => i.Name == "icon.png"));
        var viewer = Assert.IsAssignableFrom<ImageViewerViewModel>(app.Navigation.Current);
        await WaitIdleAsync(viewer, "画像のダウンロード");
        Assert.Equal(pngBytes, viewer.ImageData);

        // Real HTTP Range responses must support random-access without a full download.
        byte[] video = RandomNumberGenerator.GetBytes(200000);
        FileMetadata metadata = await app.Session.Api.UploadFileAsync(volName, "clip.mp4", video);
        using var content = app.StreamingFiles.OpenServerFile(volName, "clip.mp4", metadata, app.SessionCancellation);
        foreach (long offset in new long[] { 150000, 100, video.Length - 5 })
        {
            byte[] buffer = new byte[1000];
            int count = await content.ReadAsync(offset, buffer);
            Assert.Equal(video.Skip((int)offset).Take(count), buffer.Take(count));
        }
    }

    [Fact]
    public async Task ExpiredToken_RaisesSessionExpired()
    {
        using AppServices app = CreateApp();

        string token = await app.Session.Api.LoginAsync(AspireFixture.Username, AspireFixture.Password);
        app.Session.SetToken(token);

        bool expired = false;
        app.SessionExpired += () => expired = true;

        // 無効トークンへ差し替えて API 呼び出し → 401 検知
        app.Session.SetToken("invalid-expired-token");
        await Assert.ThrowsAsync<HttpRequestException>(() => app.Session.Api.ListVolumesAsync());

        Assert.True(expired, "401 で SessionExpired が発火するはずです (UI はログイン画面へ戻す)。");
    }

    [Fact]
    public async Task Logout_ClearsTokenAndReturnsToLogin()
    {
        using AppServices app = CreateApp();
        VolumesViewModel volumes = await LoginAsync(app);

        volumes.LogoutCommand.Execute(null);

        Assert.IsAssignableFrom<LoginViewModel>(app.Navigation.Current); // ログアウト後はログイン画面へ戻る
        // トークンが破棄されたため、以降の API 呼び出しは 401 になる
        await Assert.ThrowsAsync<HttpRequestException>(() => app.Session.Api.ListVolumesAsync());
    }
}
#endif
