using System.Net.Security;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Avalonia;
using Avalonia.Automation.Peers;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.VisualTree;
using CistaNAS.Client.Api;
using CistaNAS.Mobile.Core.Services;
using CistaNAS.Mobile.Core.ViewModels;
using CistaNAS.Mobile.Platform;
using CistaNAS.Mobile.Views;
using CistaNAS.Shared.Crypto.V8;
using AActivity = Android.App.Activity;
using AApplication = Android.App.Application;
using AButton = Android.Widget.Button;
using Button = Avalonia.Controls.Button;
using AView = Android.Views.View;
using AViewGroup = Android.Views.ViewGroup;

namespace CistaNAS.Mobile.Testing;

// Only an opt-in, separately identified Debug test APK contains this fixture.
internal sealed class AndroidUiFixture
{
    private const string Tag = "CistaNASAndroidUi";
    private sealed record Config(string Origin, string Certificate, string CertificateSha256, Guid Deployment,
        string RecipientAccount, string RecipientFingerprint, string OwnerAccount, string OwnerFingerprint,
        string OwnerCard, Guid SlotId, Guid VolumeId, Guid VideoFileId, string Username, string LoginPassword,
        string SlotPassword, string ExpectedSha, string? Mode = null, string? RootCertificate = null,
        string? VolumePassword = null, string? CommunicationPassword = null, string[]? OwnerFiles = null,
        long[]? OwnerLengths = null, bool LockPreview = false);
    private readonly Config _config;
    private readonly Uri _origin;
    private int _mixedV8MutationRequests;
    private int _mixedSuccessfulNamespaceReads;
    private readonly byte[] _certificate;
    private readonly byte[] _trustCertificate;
    private bool IsStandardLocalSlotEdit => _config.Mode is "normal-standardlocal-unused-slot-edit" or "normal-standardlocal-active-slot-edit";
    private bool IsActiveStandardLocalSlotEdit => _config.Mode == "normal-standardlocal-active-slot-edit";
    private bool IsOwnerNamespace => _config.Mode == "normal-owner-namespace";
    private bool IsOwnerNestedStream => _config.Mode == "normal-owner-nested-stream";
    private bool IsStrictPg => _config.Mode == "normal-owner-strict-pg-stream";
    private bool IsMixedPg => _config.Mode == "normal-owner-mixed-pg-sparse";
    private bool IsOwnerStream => _config.Mode == "normal-owner-stream" || IsOwnerNamespace || IsOwnerNestedStream || IsStrictPg || IsMixedPg;
    private AndroidUiFixture(Config config)
    {
        _config = config;
        _origin = new Uri(config.Origin, UriKind.Absolute);
        _certificate = Convert.FromBase64String(config.Certificate);
        _trustCertificate = IsOwnerStream ? Convert.FromBase64String(config.RootCertificate ?? "") : _certificate;
        bool ownerFixture = IsOwnerStream && !IsStrictPg && !IsMixedPg && _origin.Host == "localhost"
            && config.Username == "v8-dokan-synthetic-owner" && config.OwnerAccount == config.Username
            && config.LoginPassword == "Synthetic-dokan-Fixture-18!"
            && config.VolumePassword == "synthetic separately entered volume password"
            && config.CommunicationPassword == "synthetic owner phrase"
            && (IsOwnerNamespace ? config.OwnerFiles is null && config.OwnerLengths is null :
                config.OwnerFiles is { Length: 3 } files && config.OwnerLengths is { Length: 3 } lengths
            && files.Distinct(StringComparer.Ordinal).Count() == 3
            && files.Select((name, i) => System.Text.RegularExpressions.Regex.IsMatch(name,
                $"^qa-v8-android-owner-g{i + 1}-[0-9a-f]{{12}}\\.bin$")).All(x => x)
            && lengths.SequenceEqual(new long[] { 6L * 1024 * 1024 + 19, 7L * 1024 * 1024 + 38, 5L * 1024 * 1024 + 57 }))
            && config.VolumeId != Guid.Empty && config.Deployment != Guid.Empty && config.OwnerFingerprint.Length == 64
            && _trustCertificate.Length > 0;
        // The strict PG fixture is a separate Debug-only, synthetic, loopback mode.
        bool strictPgFixture = IsStrictPg && _origin.Host == "127.0.0.1"
            && config.Username == "qa-snapshot-owner" && config.OwnerAccount == config.Username
            && config.LoginPassword == "synthetic-PG-login9!"
            && config.VolumePassword == "synthetic PG volume password"
            && config.CommunicationPassword == "synthetic fixture signed snapshot backup"
            && config.OwnerFiles is ["pg-native-gui-sparse.bin"]
            && config.OwnerLengths is [1048613L]
            && config.ExpectedSha == "A74B410741F94229F51BC701D326C9E7840679787805A4113E37F2F5829A5B73"
            && config.VolumeId != Guid.Empty && config.Deployment != Guid.Empty && config.OwnerFingerprint.Length == 64
            && _trustCertificate.Length > 0;
        bool mixedPgFixture = IsMixedPg && _origin.Host == "127.0.0.1"
            && config.Username == "qa-snapshot-owner" && config.OwnerAccount == config.Username
            && config.LoginPassword == "synthetic-PG-login9!"
            && config.VolumePassword == "synthetic PG volume password"
            && config.CommunicationPassword == "synthetic fixture signed snapshot backup"
            && config.OwnerFiles is ["qa-v8-pg-android-sparse-g1.bin", "qa-v8-pg-android-sparse-g2.bin", "qa-v8-pg-android-sparse-g3.bin"]
            && config.OwnerLengths is [17825829L, 17825829L, 17825829L]
            && config.ExpectedSha == "85FA598FBA3749E24E49E19CAAD6FD882B10B04A034B92F4E4280A79D7E757B9"
            && config.VolumeId != Guid.Empty && config.Deployment != Guid.Empty && config.OwnerFingerprint.Length == 64
            && _trustCertificate.Length > 0;
        bool videoFixture = config.Mode is null && _origin.Host == "127.0.0.1"
            && config.Username == "other-fixture" && config.LoginPassword == "Synthetic-fixture-Password-8!"
            && config.SlotPassword == "recipient-slot-fixture-only";
        bool standardLocalEdit = IsStandardLocalSlotEdit && _origin.Host == "127.0.0.1"
            && config.Username == "qa-unpinned-standard-account" && config.RecipientAccount == config.Username
            && config.LoginPassword == "synthetic-other-login9!"
            && config.CommunicationPassword == "synthetic standard recipient communication"
            && config.SlotPassword == "" && config.OwnerAccount == (IsActiveStandardLocalSlotEdit ? config.Username : "qa-standard-program-owner")
            && config.Deployment != Guid.Empty && config.SlotId != Guid.Empty && config.VolumeId != Guid.Empty
            && config.OwnerFingerprint.Length == 64 && config.RecipientFingerprint.Length == 64
            && (!IsActiveStandardLocalSlotEdit || config.OwnerFingerprint == config.RecipientFingerprint)
            && config.OwnerCard.Length is > 0 and <=16000 && config.OwnerFiles is null && config.OwnerLengths is null;
        if (_origin.Scheme != Uri.UriSchemeHttps || _origin.AbsolutePath != "/" || _origin.UserInfo.Length != 0 ||
            _origin.Query.Length != 0 || _origin.Fragment.Length != 0 || _origin.Port < 1024 ||
            !(ownerFixture || videoFixture || strictPgFixture || mixedPgFixture || standardLocalEdit) || Convert.ToHexString(SHA256.HashData(_certificate)) != config.CertificateSha256 ||
            config.ExpectedSha.Length != 64)
            throw new InvalidDataException("Invalid isolated Android fixture.");
    }
    public static AndroidUiFixture? TryLoad()
    {
        if (AApplication.Context.PackageName != "com.cistanas.mobile.smoke") return null;
        string file = Path.Combine(AApplication.Context.FilesDir!.AbsolutePath, "android-ui-ready.json");
        if (!File.Exists(file)) return null;
        if (new FileInfo(file).Length > 32768) throw new InvalidDataException("Fixture configuration too large.");
        var config = JsonSerializer.Deserialize<Config>(File.ReadAllText(file))
            ?? throw new InvalidDataException("Empty fixture configuration.");
        var fixture = new AndroidUiFixture(config);
        File.Delete(file); // One-shot synthetic fixture input, in the private test package.
        return fixture;
    }

    private bool SameOrigin(Uri? uri) => uri is not null && uri.Scheme == _origin.Scheme
        && uri.Host == _origin.Host && uri.Port == _origin.Port && uri.UserInfo.Length == 0;

    // Test-only trust for a single explicitly supplied loopback certificate, without changing OS trust.
    private HttpMessageHandler NewHandler()
    {
        var handler = new HttpClientHandler { AllowAutoRedirect = false, UseProxy = false, UseCookies = false };
        handler.ServerCertificateCustomValidationCallback = (request, peer, _, errors) =>
        {
            if (!SameOrigin(request.RequestUri) || peer is null ||
                (errors & (SslPolicyErrors.RemoteCertificateNameMismatch | SslPolicyErrors.RemoteCertificateNotAvailable)) != 0 ||
                !CryptographicOperations.FixedTimeEquals(peer.RawData, _certificate))
            {
                if (IsMixedPg) Log($"ANDROID_OWNER_MIXED_TLS_REJECT SAME_ORIGIN={SameOrigin(request.RequestUri)} PEER={peer is not null} ERRORS={errors}");
                return false;
            }
            using var trust = X509CertificateLoader.LoadCertificate(_trustCertificate);
            using var chain = new X509Chain();
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.Add(trust);
            chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            bool built = chain.Build(peer);
            if (IsMixedPg && !built)
                Log("ANDROID_OWNER_MIXED_TLS_CHAIN_REJECT FLAGS=" + string.Join(",", chain.ChainStatus.Select(status => status.Status)));
            return built;
        };
        return new LoopbackOnlyHandler(this, handler);
    }

    private sealed class LoopbackOnlyHandler(AndroidUiFixture fixture, HttpMessageHandler transport)
        : DelegatingHandler(transport)
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (!fixture.SameOrigin(request.RequestUri))
                throw new InvalidOperationException("Fixture transport refuses other origins.");
            if (!fixture.IsMixedPg) return await base.SendAsync(request, ct).ConfigureAwait(false);
            // Fixed route categories and status/type only. Never log a URL,
            // body, credential, pin, token, header, filename or exception message.
            string path = request.RequestUri!.AbsolutePath;
            if (path.StartsWith("/api/v8/", StringComparison.Ordinal)
                && request.Method != HttpMethod.Get && request.Method != HttpMethod.Head)
                Interlocked.Increment(ref fixture._mixedV8MutationRequests);
            string route = path == "/api/v1/auth/login" ? "LOGIN"
                : path == "/api/v1/volumes" ? "LEGACY_LIST"
                : path == "/api/v8/signing-identity" ? "SIGNING"
                : path.StartsWith("/api/v8/", StringComparison.Ordinal) ? "V8_OTHER" : "OTHER";
            try
            {
                var response = await base.SendAsync(request, ct).ConfigureAwait(false);
                if (path.StartsWith("/api/v8/owner/volumes/", StringComparison.Ordinal) && path.EndsWith("/namespace", StringComparison.Ordinal)
                    && request.Method == HttpMethod.Get && response.IsSuccessStatusCode)
                    Interlocked.Increment(ref fixture._mixedSuccessfulNamespaceReads);
                if (route is "LOGIN" or "LEGACY_LIST" or "SIGNING"
                    || request.Method == HttpMethod.Head || !response.IsSuccessStatusCode)
                    Log($"ANDROID_OWNER_MIXED_HTTP ROUTE={route} METHOD={request.Method} STATUS={(int)response.StatusCode}");
                return response;
            }
            catch (Exception ex)
            {
                Log($"ANDROID_OWNER_MIXED_HTTP_FAIL ROUTE={route} METHOD={request.Method} TYPE={ex.GetType().Name}");
                throw;
            }
        }
    }

    public AppServices CreateServices()
    {
        var services = new AppServices(new AndroidSecureKeyStore(), new AndroidAppSettings(),
            new AndroidFileViewerLauncher(), NewHandler());
        services.Session.SmokeV8HandlerFactory = NewHandler;
        return services;
    }

    public async Task RunAsync(ShellView root, AppServices services)
    {
        if (IsOwnerStream) { await RunOwnerStreamAsync(root, services); return; }
        string stage = "connect";
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(3));
        var ct = deadline.Token;
        try
        {
            await WaitAsync(() => services.Navigation.Current is ConnectViewModel, ct);
            if (!IsStandardLocalSlotEdit)
            {
                stage = "preview-settings";
                await ClickAsync(root, "RAMプレビュー設定", ct);
                await WaitAsync(() => services.Navigation.Current is PreviewSettingsViewModel, ct);
                await FillNamedAsync(root, "ImageFileInput", "16", ct);
                await FillNamedAsync(root, "ImageDecodedInput", "64", ct);
                await FillNamedAsync(root, "TextSizeInput", "256", ct);
                await FillNamedAsync(root, "TotalInput", "128", ct);
                await ClickAsync(root, "保存", ct, b => b.DataContext is PreviewSettingsViewModel);
                if (services.PreviewBudget.Limits != new CistaNAS.Shared.Media.BufferedPreviewLimits(16, 64, 256, 128)
                    || CistaNAS.Shared.Media.BufferedPreviewLimits.Load(new AndroidAppSettings().PreviewLimitsJson,
                        CistaNAS.Shared.Media.BufferedPreviewLimits.MobileDefault) != services.PreviewBudget.Limits)
                    throw new InvalidOperationException("Android settings save");
                await ClickAsync(root, "既定値に戻す", ct, b => b.DataContext is PreviewSettingsViewModel);
                if (services.PreviewBudget.Limits != CistaNAS.Shared.Media.BufferedPreviewLimits.MobileDefault)
                    throw new InvalidOperationException("Android settings reset");
                if (!services.Navigation.GoBack()) throw new InvalidOperationException("settings return");
                await WaitAsync(() => services.Navigation.Current is ConnectViewModel, ct);
                Log("ANDROID_PREVIEW_SETTINGS_UI_SAVE_RESET_PASS");
            }
            stage = "connect";

            await FillAsync(root, "\u63a5\u7d9a\u5148\u306e\u540d\u524d\uff08\u4efb\u610f\uff09", "Android UI fixture", ct);
            await FillAsync(root, "https://nas.example.com", _config.Origin, ct);
            await ClickAsync(root, "\u63a5\u7d9a", ct);
            await WaitAsync(() => services.Navigation.Current is LoginViewModel, ct);
            Log("CONNECT_PAGE_TO_LOGIN");
            stage = "login";
            await FillAsync(root, "\u30e6\u30fc\u30b6\u30fc\u540d", _config.Username, ct);
            await FillAsync(root, "\u30d1\u30b9\u30ef\u30fc\u30c9", _config.LoginPassword, ct);
            await ClickAsync(root, "\u30ed\u30b0\u30a4\u30f3", ct);
            await WaitAsync(() => services.Navigation.Current is VolumesViewModel { HasV8ReceiverSlots: true }, ct);
            Log("LOGIN_TO_VOLUMES");
            stage = "receiver";
            await ClickAsync(root, "V8 \u53d7\u3051\u53d6\u308a\u30b9\u30ed\u30c3\u30c8", ct);
            await WaitAsync(() => services.Navigation.Current is V8ReceiverSlotsViewModel { Available: true, IsBusy: false }, ct);
            var vm = (V8ReceiverSlotsViewModel)services.Navigation.Current!;
            await FillAsync(root, "\u78ba\u8a8d\u6e08\u307f\u30c7\u30d7\u30ed\u30a4\u30e1\u30f3\u30c8 ID", _config.Deployment.ToString("D"), ct);
            await FillAsync(root, "\u78ba\u8a8d\u6e08\u307f\u306e\u81ea\u5206\u306e\u30a2\u30ab\u30a6\u30f3\u30c8 ID", _config.RecipientAccount, ct);
            await FillAsync(root, "\u78ba\u8a8d\u6e08\u307f\u306e\u81ea\u5206\u306e\u7f72\u540d\u30d5\u30a3\u30f3\u30ac\u30fc\u30d7\u30ea\u30f3\u30c8", _config.RecipientFingerprint, ct);
            await ClickAsync(root, "\u81ea\u5206\u306e\u7f72\u540d ID \u3092\u78ba\u8a8d", ct);
            await WaitAsync(() => vm.IsBound && vm.Slots.Any(s => s.SlotId == _config.SlotId) && !vm.IsBusy, ct);
            var slot = vm.Slots.Single(s => s.SlotId == _config.SlotId);
            if (IsStandardLocalSlotEdit)
            {
                stage = IsActiveStandardLocalSlotEdit ? "standardlocal-active-slot-edit" : "standardlocal-unused-slot-edit";
                await RunStandardLocalSlotEditAsync(root,services,vm,slot,ct);
                return;
            }

            await ClickAsync(root, "\u3053\u306e\u30b9\u30ed\u30c3\u30c8\u306e\u53d7\u4fe1\u5019\u88dc", ct, b => Equals(b.CommandParameter, slot));
            await WaitAsync(() => vm.ReceivedVolumes.Any(row => row.VolumeId == _config.VolumeId) && !vm.IsBusy, ct);
            var volumes = await FindAsync<ListBox>(root, l => l.Name == "ReceivedVolumeList", ct);
            volumes.SetCurrentValue(SelectingItemsControl.SelectedItemProperty, vm.ReceivedVolumes.Single(row => row.VolumeId == _config.VolumeId));
            await FillNamedAsync(root, "ReceivedOwnerCardInput", _config.OwnerCard, ct);
            await FillNamedAsync(root, "ReceivedOwnerAccountInput", _config.OwnerAccount, ct);
            await FillNamedAsync(root, "ReceivedOwnerFingerprintInput", _config.OwnerFingerprint, ct);
            await ClickAsync(root, "\u53d7\u4fe1\u5019\u88dc\u306e\u7f72\u540d\u3092\u7167\u5408", ct);
            await WaitAsync(() => vm.HasCertifiedSelection && !vm.IsBusy, ct);
            Log("INDEPENDENT_SELF_OWNER_CONFIRMED");
            stage = "files";
            await ClickAsync(root, "\u5171\u6709\u30d5\u30a1\u30a4\u30eb\u5019\u88dc\u3092\u8868\u793a", ct);
            await WaitAsync(() => vm.ReceivedFiles.Any(row => row.FileId == _config.VideoFileId) && !vm.IsBusy, ct);
            var files = await FindAsync<ListBox>(root, l => l.Name == "ReceivedFileList", ct);
            files.SetCurrentValue(SelectingItemsControl.SelectedItemProperty, vm.ReceivedFiles.Single(row => row.FileId == _config.VideoFileId));
            await WaitAsync(() => vm.HasReceivedVideoCandidate, ct);
            Log("CERTIFIED_VIDEO_SELECTED");
            stage = "viewer";
            await PlayTwiceAsync(root, vm, ct);
            stage = "logout";
            await ClickAsync(root, "<", ct);
            await WaitAsync(() => services.Navigation.Current is VolumesViewModel, ct);
            await ClickAsync(root, "\u30ed\u30b0\u30a2\u30a6\u30c8", ct);
            await WaitAsync(() => services.Navigation.Current is LoginViewModel or ConnectViewModel, ct);
            Log($"ANDROID_UI_PATH_PASS OPENS=2 FULL_SHA={_config.ExpectedSha} SAME_PID={Android.OS.Process.MyPid()} CACHE_CLEAR LOGOUT");
        }
        catch (Exception ex)
        {
            Android.Util.Log.Error(Tag, $"ANDROID_UI_PATH_FAIL STAGE={stage} TYPE={ex.GetType().Name} DETAIL={ex.Message}");
            services.ClearSession();
        }
    }

    // This is the real application view path, including the Android storage
    // picker. The operator selects each generated Downloads file in the
    // platform DocumentsUI. No picker/stream injection or preinstalled token.
    private async Task RunOwnerStreamAsync(ShellView root, AppServices services)
    {
        string stage = "connect";
        Dictionary<string, string>? privateBefore = null;
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(8));
        var ct = deadline.Token;
        async Task VerifyOwnerHomeAsync()
        {
            if (IsMixedPg)
            {
                await WaitAsync(() => services.Navigation.Current is VolumesViewModel
                        { HasV8OwnerVolumes: true, V8CreationProfileResolved: true, IsV8DefaultCreation: true } mixed
                    && mixed.Volumes.Any(v => v.Name == "group__qa-old-v7-mixed")
                    && root.GetVisualDescendants().OfType<ListBox>().Any(x => x.Name == "VolumesList" && x.IsEffectivelyVisible)
                    && root.GetVisualDescendants().OfType<TextBlock>().Any(x => x.IsEffectivelyVisible && x.Text == "group__qa-old-v7-mixed")
                    && root.GetVisualDescendants().OfType<Button>().Any(x => x.IsEffectivelyVisible && x.IsEffectivelyEnabled && Equals(x.Content, "V8 で作成（既定）"))
                    && root.GetVisualDescendants().OfType<Button>().Any(x => x.IsEffectivelyVisible && Equals(x.Content, "旧方式で作成（任意）")), ct);
                Log("ANDROID_OWNER_MIXED_PG_V8_DEFAULT_V7_VISIBLE");
            }
            else
                await WaitAsync(() => root.GetVisualDescendants().OfType<TextBlock>()
                        .Any(x => x.Name == "MobileV8VolumeHome" && x.IsVisible)
                    && root.GetVisualDescendants().OfType<ListBox>()
                        .Any(x => x.Name == "VolumesList" && !x.IsVisible), ct);
        }
        try
        {
            if (IsMixedPg)
            {
                stage = "private-storage-baseline";
                // This opt-in mode runs only in the dedicated hosted synthetic
                // package; the one-shot configuration has already been removed.
                // AndroidX ProfileInstaller/Verifier runs shortly after the first
                // frame. Let the platform initialize before taking the baseline.
                await Task.Delay(TimeSpan.FromSeconds(10), ct);
                privateBefore = SnapshotPrivateFiles();
                stage = "connect";
            }
            await WaitAsync(() => services.Navigation.Current is ConnectViewModel, ct);
            await FillAsync(root, "接続先の名前（任意）", "Android owner UI fixture", ct);
            await FillAsync(root, "https://nas.example.com", _config.Origin, ct);
            await ClickAsync(root, "接続", ct);
            await WaitAsync(() => services.Navigation.Current is LoginViewModel, ct);
            Log("ANDROID_OWNER_CONNECT_PAGE_TO_LOGIN");
            stage = "login";
            await FillAsync(root, "ユーザー名", _config.Username, ct);
            await FillAsync(root, "パスワード", _config.LoginPassword, ct);
            await ClickAsync(root, "ログイン", ct);
            if (IsMixedPg)
            {
                await WaitAsync(() => services.Navigation.Current is VolumesViewModel, ct);
                Log("ANDROID_OWNER_MIXED_LOGIN_NAVIGATED");
                stage = "mixed-capability";
            }
            await WaitAsync(() => services.Navigation.Current is VolumesViewModel { HasV8OwnerVolumes: true }, ct);
            if (IsMixedPg)
            {
                Log("ANDROID_OWNER_MIXED_CAPABILITY_READY");
                stage = "mixed-home";
            }
            await VerifyOwnerHomeAsync();
            if (!IsMixedPg) Log("ANDROID_OWNER_V8_PRIMARY_VOLUME_HOME");
            Log("ANDROID_OWNER_LOGIN_TO_VOLUMES");
            if (IsMixedPg)
            {
                stage = "mixed-nonsecret-preference";
                await ClickAsync(root, "RAMプレビュー設定", ct);
                await WaitAsync(() => services.Navigation.Current is PreviewSettingsViewModel, ct);
                var preferences = (PreviewSettingsViewModel)services.Navigation.Current!;
                await FillNamedAsync(root, "TextSizeInput", "8", ct);
                await ClickAsync(root, "保存", ct);
                await WaitAsync(() => preferences.Status == "保存しました。次のプレビューから適用します。", ct);
                await ClickAsync(root, "<", ct);
                await WaitAsync(() => services.Navigation.Current is VolumesViewModel { HasV8OwnerVolumes: true }, ct);
                await VerifyOwnerHomeAsync();
            }
            stage = "owner-pin";
            await ClickAsync(root, IsMixedPg ? "V8 で作成（既定）" : "V8 所有ボリューム", ct);
            await WaitAsync(() => services.Navigation.Current is V8OwnerVolumesViewModel { Available: true, IsBusy: false }, ct);
            var vm = (V8OwnerVolumesViewModel)services.Navigation.Current!;
            if (vm.IsReadOnly || ((IsStrictPg || IsMixedPg) ? vm.IsControlReadOnly || !vm.UsesSignedCreation : !vm.IsControlReadOnly))
                throw new InvalidOperationException("Expected explicit verified normal writer and control-plane mode.");
            await FillNamedAsync(root, "OwnerDeploymentInput", _config.Deployment.ToString("D"), ct);
            await FillNamedAsync(root, "OwnerFingerprintInput", _config.OwnerFingerprint, ct);
            await ClickAsync(root, "署名指紋を照合", ct);
            await WaitAsync(() => vm.IsBound && vm.VolumeIds.Contains(_config.VolumeId) && !vm.IsBusy, ct);
            var volumeList = await FindAsync<ListBox>(root, l => l.Name == "OwnerVolumeList", ct);
            volumeList.SetCurrentValue(SelectingItemsControl.SelectedItemProperty, _config.VolumeId);
            await WaitAsync(() => vm.SelectedId == _config.VolumeId, ct);
            Log("ANDROID_OWNER_PIN_AND_VOLUME_CONFIRMED");
            if (IsOwnerNamespace)
            {
                stage = "namespace";
                await RunOwnerNamespaceAsync(root, vm, ct);
                stage = "logout";
                await ClickAsync(root, "<", ct);
                await WaitAsync(() => services.Navigation.Current is VolumesViewModel, ct);
                await ClickAsync(root, "ログアウト", ct);
                await WaitAsync(() => services.Navigation.Current is LoginViewModel or ConnectViewModel, ct);
                Log($"ANDROID_OWNER_NAMESPACE_PATH_PASS SAME_PID={Android.OS.Process.MyPid()} LOGOUT");
                return;
            }
            string initialName = IsOwnerNestedStream ? "docs/work/" + _config.OwnerFiles![0] : _config.OwnerFiles![0];
            if (IsOwnerNestedStream)
            {
                stage = "nested-destination";
                foreach (string directory in new[] { "docs", "docs/work" })
                {
                    await FillNamedAsync(root, "OwnerNamespaceDestination", directory, ct);
                    await FillNamedAsync(root, "OwnerFilePasswordInput", _config.VolumePassword!, ct);
                    await FillNamedAsync(root, "OwnerFileSigningInput", _config.CommunicationPassword!, ct);
                    await ClickAsync(root, "フォルダー作成を準備", ct);
                    await WaitAsync(() => !vm.IsBusy && vm.HasNamespaceDraft, ct);
                    await ClickAsync(root, "確認して操作・同じ操作を再確認", ct);
                    await WaitAsync(() => !vm.IsBusy && !vm.HasNamespaceDraft, ct);
                    if (!vm.FileStatus.Contains("操作を確認しました", StringComparison.Ordinal)) throw new IOException("Folder not created.");
                    await FillNamedAsync(root, "OwnerFilePasswordInput", _config.VolumePassword!, ct);
                    await ClickAsync(root, "署名付きファイル一覧を表示", ct);
                    await WaitAsync(() => !vm.IsBusy && vm.NamespaceEntries.Any(e => e.Path == directory && e.FileScope is null), ct);
                }
                var folder = vm.NamespaceEntries.Single(e => e.Path == "docs/work" && e.FileScope is null);
                var folders = await FindAsync<ListBox>(root, l => l.Name == "OwnerNamespaceList", ct);
                folders.SetCurrentValue(SelectingItemsControl.SelectedItemProperty, folder);
                await WaitAsync(() => vm.SelectedNamespaceEntry == folder && vm.CanPrepareFileInFolder, ct);
                Log("ANDROID_OWNER_NESTED_DESTINATION_VERIFIED docs/work");
            }
            if (IsMixedPg)
            {
                // A separate actual platform picker cancellation before the first write.
                // The host confirms DocumentsUI is foreground and presses Android Back.
                // No picker or stream injection, and no app storage mutation call.
                stage = "picker-cancel-g1";
                int beforeMutations = Volatile.Read(ref _mixedV8MutationRequests);
                await FillNamedAsync(root, "OwnerFilePasswordInput", _config.VolumePassword!, ct);
                await FillNamedAsync(root, "OwnerFileSigningInput", _config.CommunicationPassword!, ct);
                await ClickAsync(root, "ファイルを選択して準備", ct);
                Log("ANDROID_OWNER_CANCEL_PICKER_OPEN");
                await WaitAsync(() => !vm.IsBusy && vm.FileStatus == "ファイル選択を取り消しました。", ct);
                if (vm.HasFileDraft || !string.IsNullOrEmpty(vm.FilePassword) || !string.IsNullOrEmpty(vm.FileSigningPassword)
                    || vm.SelectedId != _config.VolumeId || services.Navigation.Current != vm
                    || Volatile.Read(ref _mixedV8MutationRequests) != beforeMutations)
                    throw new InvalidOperationException("Picker cancel retained a draft, password, changed scope, or made a V8 mutation request.");
                // Verify the new signed volume still has no file or folder publication,
                // rather than treating an unchanged local draft as the entire result.
                int beforeReads = Volatile.Read(ref _mixedSuccessfulNamespaceReads);
                await FillNamedAsync(root, "OwnerFilePasswordInput", _config.VolumePassword!, ct);
                await ClickAsync(root, "署名付きファイル一覧を表示", ct);
                await WaitAsync(() => !vm.IsBusy && string.IsNullOrEmpty(vm.FilePassword), ct);
                if (vm.FileStatus != "照合できるファイルはありません。" || Volatile.Read(ref _mixedSuccessfulNamespaceReads) <= beforeReads
                    || vm.HasExistingFiles || vm.NamespaceEntries.Count != 0 || vm.HasFileDraft
                    || Volatile.Read(ref _mixedV8MutationRequests) != beforeMutations || !vm.CanPrepareFile)
                    throw new InvalidOperationException("Cancelled picker did not leave the empty signed namespace and retry path.");
                Log("ANDROID_OWNER_CANCEL_PICKER_PASS NO_DRAFT NO_V8_MUTATION EMPTY_NAMESPACE PASSWORDS_CLEARED RETRY_READY");
            }
            V8PinnedReadScope? scope = null;
            for (int index = 0; index < (IsStrictPg ? 1 : 3); index++)
            {
                stage = $"picker-g{index + 1}";
                if (index > 0)
                {
                    var existing = await FindAsync<ListBox>(root, l => l.Name == "OwnerExistingFileList", ct);
                    var previous = vm.ExistingFiles.Single(e => e.Path == initialName && e.Scope == scope);
                    existing.SetCurrentValue(SelectingItemsControl.SelectedItemProperty, previous);
                    await WaitAsync(() => vm.SelectedExistingFile == previous, ct);
                }
                await FillNamedAsync(root, "OwnerFilePasswordInput", _config.VolumePassword!, ct);
                await FillNamedAsync(root, "OwnerFileSigningInput", _config.CommunicationPassword!, ct);
                await ClickAsync(root, index == 0 ? IsOwnerNestedStream ? "選択フォルダーにファイルを追加" : "ファイルを選択して準備"
                    : "選択した既存ファイルの置換を準備（未送信）", ct);
                Log($"ANDROID_OWNER_PICK_G{index + 1} NAME={_config.OwnerFiles[index]}");
                using (var picker = CancellationTokenSource.CreateLinkedTokenSource(ct))
                {
                    picker.CancelAfter(TimeSpan.FromSeconds(90));
                    while (!vm.HasFileDraft || vm.IsBusy) await Task.Delay(50, picker.Token);
                }
                if (!vm.FilePrepared.Contains(_config.OwnerFiles[index], StringComparison.Ordinal)
                    || IsOwnerNestedStream && !vm.FilePrepared.Contains(initialName, StringComparison.Ordinal)
                    || !string.IsNullOrEmpty(vm.FilePassword) || !string.IsNullOrEmpty(vm.FileSigningPassword))
                    throw new InvalidOperationException("Wrong picker name or retained password.");
                Log($"ANDROID_OWNER_PREPARED_G{index + 1} PASSWORD_FIELDS_CLEARED");
                stage = $"save-g{index + 1}";
                await ClickAsync(root, "確認してファイルを保存・再試行", ct);
                using (var save = CancellationTokenSource.CreateLinkedTokenSource(ct))
                {
                    save.CancelAfter(TimeSpan.FromSeconds(90));
                    while (vm.HasFileDraft || vm.IsBusy) await Task.Delay(50, save.Token);
                }
                if (!vm.FileStatus.Contains(index == 0 ? "共有用署名の保存を確認" : "名前を変えずに置換しました", StringComparison.Ordinal))
                    throw new InvalidOperationException("Save was not confirmed.");
                await FillNamedAsync(root, "OwnerFilePasswordInput", _config.VolumePassword!, ct);
                await ClickAsync(root, "署名付きファイル一覧を表示", ct);
                await WaitAsync(() => !vm.IsBusy && vm.ExistingFiles.Any(e => e.Path == initialName), ct);
                var current = vm.ExistingFiles.Single(e => e.Path == initialName).Scope;
                if (current.ContentGeneration != index + 1 || scope is not null && current.File != scope.File)
                    throw new InvalidOperationException("Unexpected saved filename, file ID, or generation.");
                scope = current;
                Log($"ANDROID_OWNER_SAVED_G{index + 1} FILE={current.File.FileId:D}");
                if (IsMixedPg && index == 0)
                {
                    // Host rotates only the isolated hosted emulator. Observe actual Android
                    // configuration and the same authenticated signed list, not a simulated resized control.
                    stage = "r282-list-rotate";
                    int mutations = Volatile.Read(ref _mixedV8MutationRequests);
                    bool IsOrientation(Android.Content.Res.Orientation orientation) =>
                        AApplication.Context.Resources?.Configuration?.Orientation == orientation;
                    bool SameList() => ReferenceEquals(services.Navigation.Current, vm)
                        && vm.SelectedId == _config.VolumeId && !vm.IsBusy && !vm.HasFileDraft
                        && string.IsNullOrEmpty(vm.FilePassword) && string.IsNullOrEmpty(vm.FileSigningPassword)
                        && vm.ExistingFiles.Count(e => e.Path == initialName && e.Scope == current) == 1
                        && Volatile.Read(ref _mixedV8MutationRequests) == mutations;
                    if (!IsOrientation(Android.Content.Res.Orientation.Portrait) || !SameList())
                        throw new InvalidOperationException("Expected portrait unchanged signed list before rotation.");
                    Log("ANDROID_OWNER_R282_LIST_ROTATE_READY");
                    await WaitAsync(() => IsOrientation(Android.Content.Res.Orientation.Landscape), ct);
                    await WaitAsync(SameList, ct);
                    Log("ANDROID_OWNER_R282_LIST_LANDSCAPE_SAME_SCOPE");
                    await WaitAsync(() => IsOrientation(Android.Content.Res.Orientation.Portrait), ct);
                    await WaitAsync(SameList, ct);
                    Log("ANDROID_OWNER_R282_LIST_PORTRAIT_SAME_SCOPE NO_MUTATION NO_DRAFT");
                }
                if (IsOwnerNestedStream) Log($"ANDROID_OWNER_NESTED_SAVED_G{index + 1} VERIFIED_FOLDER_SCOPE");
            }
            stage = "logout";
            await ClickAsync(root, "<", ct);
            await WaitAsync(() => services.Navigation.Current is VolumesViewModel, ct);
            await ClickAsync(root, "ログアウト", ct);
            await WaitAsync(() => services.Navigation.Current is LoginViewModel or ConnectViewModel, ct);
            if (IsStrictPg || IsMixedPg)
            {
                stage = "pg-relogin";
                if (services.Navigation.Current is ConnectViewModel)
                {
                    await FillAsync(root, "接続先の名前（任意）", "Android owner UI fixture", ct);
                    await FillAsync(root, "https://nas.example.com", _config.Origin, ct);
                    await ClickAsync(root, "接続", ct);
                    await WaitAsync(() => services.Navigation.Current is LoginViewModel, ct);
                }
                await FillAsync(root, "ユーザー名", _config.Username, ct);
                await FillAsync(root, "パスワード", _config.LoginPassword, ct);
                await ClickAsync(root, "ログイン", ct);
                if (IsMixedPg)
                {
                    await WaitAsync(() => services.Navigation.Current is VolumesViewModel, ct);
                    stage = "mixed-relogin-capability";
                }
                await WaitAsync(() => services.Navigation.Current is VolumesViewModel { HasV8OwnerVolumes: true }, ct);
                if (IsMixedPg) { stage = "mixed-relogin-home"; await VerifyOwnerHomeAsync(); }
                await ClickAsync(root, IsMixedPg ? "V8 で作成（既定）" : "V8 所有ボリューム", ct);
                await WaitAsync(() => services.Navigation.Current is V8OwnerVolumesViewModel
                    { Available: true, IsBusy: false, UsesSignedCreation: true, IsControlReadOnly: false, IsReadOnly: false }, ct);
                var reopened = (V8OwnerVolumesViewModel)services.Navigation.Current!;
                await FillNamedAsync(root, "OwnerDeploymentInput", _config.Deployment.ToString("D"), ct);
                await FillNamedAsync(root, "OwnerFingerprintInput", _config.OwnerFingerprint, ct);
                await ClickAsync(root, "署名指紋を照合", ct);
                await WaitAsync(() => reopened.IsBound && reopened.VolumeIds.Contains(_config.VolumeId) && !reopened.IsBusy, ct);
                var reopenedList = await FindAsync<ListBox>(root, l => l.Name == "OwnerVolumeList", ct);
                reopenedList.SetCurrentValue(SelectingItemsControl.SelectedItemProperty, _config.VolumeId);
                await WaitAsync(() => reopened.SelectedId == _config.VolumeId, ct);
                await FillNamedAsync(root, "OwnerFilePasswordInput", _config.VolumePassword!, ct);
                await ClickAsync(root, "署名付きファイル一覧を表示", ct);
                await WaitAsync(() => !reopened.IsBusy && reopened.ExistingFiles.Any(e => e.Path == initialName), ct);
                if (scope is null || reopened.ExistingFiles.Single(e => e.Path == initialName).Scope != scope)
                    throw new InvalidDataException("Strict signed file scope changed after relogin.");
                Log(IsMixedPg ? "ANDROID_OWNER_MIXED_PG_RELOGIN_SIGNED_SCOPE" : "ANDROID_OWNER_STRICT_PG_RELOGIN_SIGNED_SCOPE");
                await ClickAsync(root, "<", ct);
                await WaitAsync(() => services.Navigation.Current is VolumesViewModel, ct);
                await ClickAsync(root, "ログアウト", ct);
                await WaitAsync(() => services.Navigation.Current is LoginViewModel or ConnectViewModel, ct);
                if (IsMixedPg)
                {
                    stage = "mixed-private-storage-after-logout";
                    if (services.Settings.Username is not null || services.PreviewBudget.Limits.TextKiB != 8
                        || privateBefore is null)
                        throw new InvalidDataException("Mixed session or numeric preference did not clear/retain as expected.");
                    VerifyMixedPrivateStorage(privateBefore);
                }
                Log(IsMixedPg
                    ? $"ANDROID_OWNER_MIXED_PG_PATH_PASS G1_G2_G3 SAME_PID={Android.OS.Process.MyPid()} LOGOUT"
                    : $"ANDROID_OWNER_STRICT_PG_PATH_PASS G1 SAME_PID={Android.OS.Process.MyPid()} LOGOUT");
            }
            else Log($"ANDROID_OWNER_PATH_PASS G1_G2_G3 SAME_PID={Android.OS.Process.MyPid()} LOGOUT");
        }
        catch (Exception ex)
        {
            if (IsMixedPg)
            {
                // Diagnose auth/capability/layout independently on this synthetic
                // screen. Do not emit error messages, actual labels or data.
                try
                {
                    var current = services.Navigation.Current;
                    if (current is VolumesViewModel home)
                    {
                        var list = root.GetVisualDescendants().OfType<ListBox>().FirstOrDefault(x => x.Name == "VolumesList");
                        bool oldText = root.GetVisualDescendants().OfType<TextBlock>().Any(x => x.IsEffectivelyVisible && x.Text == "group__qa-old-v7-mixed");
                        bool create = root.GetVisualDescendants().OfType<Button>().Any(x => x.IsEffectivelyVisible && x.IsEffectivelyEnabled && Equals(x.Content, "V8 で作成（既定）"));
                        bool legacy = root.GetVisualDescendants().OfType<Button>().Any(x => x.IsEffectivelyVisible && Equals(x.Content, "旧方式で作成（任意）"));
                        Log($"ANDROID_OWNER_MIXED_DIAGNOSTICS NAV=VOLUMES BUSY={home.IsBusy} ERROR={home.Error is not null} PROFILE={home.V8CreationProfileResolved} DEFAULT={home.IsV8DefaultCreation} OWNER={home.HasV8OwnerVolumes} TOTAL={home.Volumes.Count} LEGACY_MODEL={home.Volumes.Any(v => v.Name == "group__qa-old-v7-mixed")} LIST_VISIBLE={list?.IsEffectivelyVisible == true} LIST_WIDTH={list?.Bounds.Width ?? 0:F0} LIST_HEIGHT={list?.Bounds.Height ?? 0:F0} LEGACY_TEXT={oldText} CREATE={create} LEGACY_BUTTON={legacy}");
                    }
                    else if (current is BusyViewModelBase busy)
                        Log($"ANDROID_OWNER_MIXED_DIAGNOSTICS NAV={current.GetType().Name} BUSY={busy.IsBusy} ERROR={busy.Error is not null}");
                    else Log("ANDROID_OWNER_MIXED_DIAGNOSTICS NAV=" + (current?.GetType().Name ?? "none"));
                }
                catch (Exception diagnostic) { Log("ANDROID_OWNER_MIXED_DIAGNOSTICS_FAILED TYPE=" + diagnostic.GetType().Name); }
            }
            Android.Util.Log.Error(Tag, $"ANDROID_OWNER_PATH_FAIL STAGE={stage} TYPE={ex.GetType().Name}");
            services.ClearSession();
        }
    }

    // Bounded hash inventory of the isolated app's own FilesDir, CacheDir
    // and NoBackupFilesDir. Do not traverse symlinks or external storage.
    // The explicit synthetic DocumentsUI source files are outside these roots.
    private static Dictionary<string, string> SnapshotPrivateFiles()
    {
        var context = AApplication.Context;
        string data = context.DataDir?.AbsolutePath ?? throw new InvalidDataException("Private data directory is unavailable.");
        var roots = new[]
        {
            ("files", context.FilesDir?.AbsolutePath),
            ("cache", context.CacheDir?.AbsolutePath),
            ("no-backup", context.NoBackupFilesDir?.AbsolutePath),
            ("other-prefs", Path.Combine(data, "shared_prefs")),
            ("databases", Path.Combine(data, "databases"))
        };
        var snapshot = new Dictionary<string, string>(StringComparer.Ordinal);
        long total = 0;
        foreach (var (kind, root) in roots)
        {
            if (root is null) throw new InvalidDataException("Private directory is unavailable.");
            if (!Directory.Exists(root)) continue;
            var options = new System.IO.EnumerationOptions
            {
                RecurseSubdirectories = true, IgnoreInaccessible = false,
                AttributesToSkip = FileAttributes.ReparsePoint
            };
            foreach (string file in Directory.EnumerateFiles(root, "*", options))
            {
                // The one expected settings record is independently schema-
                // checked, including its durable XML after process stop.
                if (kind == "other-prefs" && Path.GetRelativePath(root, file) == "cistanas_settings.xml") continue;
                long length = new FileInfo(file).Length;
                if (kind == "files" && IsVerifiedAndroidRuntimeMetadata(context, root, file, length))
                    continue;
                if (snapshot.Count >= 512 || length < 0 || length > 64L * 1024 * 1024 - total)
                    throw new InvalidDataException("Synthetic private inventory exceeded its bounded inspection budget.");
                total += length;
                string digest;
                if (length == 0) digest = Convert.ToHexString(SHA256.HashData(Array.Empty<byte>()));
                else
                {
                    using var stream = File.OpenRead(file);
                    if (stream.Length != length) throw new InvalidDataException("Synthetic private file changed during inspection.");
                    digest = Convert.ToHexString(SHA256.HashData(stream));
                }
                snapshot.Add(kind + "/" + Path.GetRelativePath(root, file),
                    length.ToString(System.Globalization.CultureInfo.InvariantCulture) + ":" + digest);
            }
        }
        return snapshot;
    }

    // AndroidX persists only APK compilation bookkeeping in these two
    // exact files. Validate the complete binary record against this package's
    // installation timestamp; never accept a file merely by its name.
    // https://github.com/androidx/androidx/tree/androidx-main/profileinstaller/profileinstaller/src/main/java/androidx/profileinstaller
    private static bool IsVerifiedAndroidRuntimeMetadata(Android.Content.Context context, string root, string file, long length)
    {
        string relative = Path.GetRelativePath(root, file);
        bool skip = relative == "profileinstaller_profileWrittenFor_lastUpdateTime.dat";
        bool verifier = relative == "profileInstalled";
        if (!skip && !verifier) return false;

        int expectedLength = skip ? 8 : 24;
        if (length != expectedLength) throw new InvalidDataException("Unexpected Android runtime metadata length.");
        var package = context.PackageManager?.GetPackageInfo(context.PackageName!,
            Android.Content.PM.PackageInfoFlags.MetaData);
        if (package is null || package.LastUpdateTime <= 0) throw new InvalidDataException("Cannot verify Android runtime metadata installation.");

        Span<byte> record = stackalloc byte[24];
        using (var stream = File.OpenRead(file))
        {
            if (stream.Length != expectedLength) throw new InvalidDataException("Android runtime metadata changed while opening.");
            stream.ReadExactly(record[..expectedLength]);
            if (stream.ReadByte() != -1) throw new InvalidDataException("Unexpected trailing Android runtime metadata.");
        }
        long updateTime = System.Buffers.Binary.BinaryPrimitives.ReadInt64BigEndian(record[(skip ? 0 : 8)..]);
        if (updateTime != package.LastUpdateTime) throw new InvalidDataException("Android runtime metadata timestamp mismatch.");
        if (verifier)
        {
            int schema = System.Buffers.Binary.BinaryPrimitives.ReadInt32BigEndian(record);
            int result = System.Buffers.Binary.BinaryPrimitives.ReadInt32BigEndian(record[4..]);
            long profileSize = System.Buffers.Binary.BinaryPrimitives.ReadInt64BigEndian(record[16..]);
            if (schema != 1 || (result is not (0 or 1 or 2 or 3 or 327680))
                || profileSize < 0 || profileSize > 64L * 1024 * 1024)
                throw new InvalidDataException("Invalid Android runtime metadata schema.");
        }
        Android.Util.Log.Info(Tag, skip
            ? "ANDROID_OWNER_PRIVATE_RUNTIME_METADATA PROFILE_INSTALLER_TIMESTAMP_ONLY"
            : "ANDROID_OWNER_PRIVATE_RUNTIME_METADATA PROFILE_VERIFIER_FIXED_SCHEMA");
        return true;
    }

    private void VerifyMixedPrivateStorage(Dictionary<string, string> before)
    {
        if (!IsMixedPg || AApplication.Context.PackageName != "com.cistanas.mobile.smoke")
            throw new InvalidOperationException("Private inventory is only for the synthetic mixed fixture.");
        var context = AApplication.Context;
        string files = context.FilesDir?.AbsolutePath ?? throw new InvalidDataException("Missing private files directory.");
        if (File.Exists(Path.Combine(files, "android-ui-ready.json"))
            || Directory.Exists(Path.Combine(files, "secrets"))
                && Directory.EnumerateFileSystemEntries(Path.Combine(files, "secrets")).Any())
            throw new InvalidDataException("Synthetic fixture configuration or secret files remain.");
        using (var ks = Java.Security.KeyStore.GetInstance("AndroidKeyStore")!)
        {
            ks.Load(null);
            if (ks.ContainsAlias("cistanas-storage-key"))
                throw new InvalidDataException("Unexpected persistent application key-store alias.");
        }
        var after = SnapshotPrivateFiles();
        bool unchanged = before.Count == after.Count && before.All(p =>
            after.TryGetValue(p.Key, out var digest) && string.Equals(digest, p.Value, StringComparison.Ordinal));
        if (!unchanged)
        {
            // Only categories and counts; never print paths, data or digests.
            foreach (string kind in new[] { "files", "cache", "no-backup", "other-prefs", "databases" })
                Log($"ANDROID_OWNER_MIXED_PRIVATE_INVENTORY CATEGORY={kind} BEFORE={before.Keys.Count(k => k.StartsWith(kind + "/", StringComparison.Ordinal))} AFTER={after.Keys.Count(k => k.StartsWith(kind + "/", StringComparison.Ordinal))}");
            throw new InvalidDataException("Unexpected changes in synthetic app-owned private files.");
        }
        var prefs = context.GetSharedPreferences("cistanas_settings", Android.Content.FileCreationMode.Private)
            ?? throw new InvalidDataException("Missing synthetic preferences.");
        var all = prefs.All ?? throw new InvalidDataException("Missing synthetic preference keys.");
        if (!all.Keys.OrderBy(k => k, StringComparer.Ordinal).SequenceEqual(
            new[] { "preview_limits_v1", "server_profiles_v1" }, StringComparer.Ordinal))
            throw new InvalidDataException("Unexpected persistent preference keys.");
        using var profiles = JsonDocument.Parse(prefs.GetString("server_profiles_v1", null) ?? throw new InvalidDataException());
        var saved = profiles.RootElement;
        string expectedUrl = _origin.GetLeftPart(UriPartial.Authority);
        if (!saved.EnumerateObject().Select(p => p.Name).OrderBy(k => k, StringComparer.Ordinal)
                .SequenceEqual(new[] { "Profiles", "SelectedUrl" }, StringComparer.Ordinal)
            || saved.GetProperty("SelectedUrl").GetString() != expectedUrl
            || saved.GetProperty("Profiles").GetArrayLength() != 1)
            throw new InvalidDataException("Unexpected persisted profile shape.");
        var profile = saved.GetProperty("Profiles")[0];
        if (!profile.EnumerateObject().Select(p => p.Name).OrderBy(k => k, StringComparer.Ordinal)
                .SequenceEqual(new[] { "Name", "Url" }, StringComparer.Ordinal)
            || profile.GetProperty("Name").GetString() != "Android owner UI fixture"
            || profile.GetProperty("Url").GetString() != expectedUrl)
            throw new InvalidDataException("Unexpected persisted profile fields.");
        using var preview = JsonDocument.Parse(prefs.GetString("preview_limits_v1", null) ?? throw new InvalidDataException());
        var limits = preview.RootElement;
        string[] numeric = ["ImageFileMiB", "ImageDecodedMiB", "TextKiB", "TotalMiB"];
        if (!numeric.All(k => limits.TryGetProperty(k, out var v) && v.TryGetInt32(out _))
            || limits.GetProperty("TextKiB").GetInt32() != 8
            || limits.EnumerateObject().Any(p => !numeric.Contains(p.Name, StringComparer.Ordinal)
                && !(p.Name == "IsValid" && p.Value.ValueKind == JsonValueKind.True)))
            throw new InvalidDataException("Unexpected persistent preview preference shape.");
        Log("ANDROID_OWNER_MIXED_PRIVATE_STORAGE_UNCHANGED NO_SECRET_FILES NO_KEYSTORE_ALIAS ONLY_PROFILE_AND_NUMERIC_PREFS");
    }

    // These actions use the same visible controls as a normal owner; no API/VM
    // command is invoked directly and no password, selection or response is injected.
    private async Task RunOwnerNamespaceAsync(ShellView root, V8OwnerVolumesViewModel vm, CancellationToken ct)
    {
        const string initial = "dokan-ro-note.bin", removed = "qa-mobile-delete.bin";
        const string moved = "Archive/work/Renamed.bin";
        await RefreshAsync();
        var scope = vm.NamespaceEntries.Single(e => e.Path == initial).FileScope
            ?? throw new InvalidDataException("Initial source was not verified.");
        await PrepareAsync("フォルダー作成を準備", null, "docs");
        await ClickAsync(root, "未送信の操作を取り消す", ct);
        await WaitAsync(() => !vm.HasNamespaceDraft && !vm.IsBusy, ct);
        await RefreshAsync();
        if (vm.NamespaceEntries.Any(e => e.Path == "docs")) throw new InvalidDataException("Cancelled name appeared.");
        await PerformAsync("フォルダー作成を準備", null, "docs");
        await PerformAsync("フォルダー作成を準備", null, "docs/work");
        await PerformAsync("選択項目の移動・名前変更を準備", initial, "docs/work/renamed.bin");
        await PerformAsync("選択項目の移動・名前変更を準備", "docs", "Archive");
        await PerformAsync("選択項目の移動・名前変更を準備", "Archive/work/renamed.bin", moved);
        if (vm.NamespaceEntries.Single(e => e.Path == moved).FileScope != scope)
            throw new InvalidDataException("Move changed the verified file scope.");
        Log("ANDROID_OWNER_NAMESPACE_STEP_NONEMPTY_REFUSAL");
        await SelectAsync("Archive"); await PasswordsAsync();
        await ClickAsync(root, "選択項目の削除を準備（空フォルダーのみ）", ct);
        await WaitAsync(() => !vm.IsBusy && (!vm.HasNamespaceDraft && vm.FileStatus.StartsWith("操作を準備できません", StringComparison.Ordinal)), ct);
        Log("ANDROID_OWNER_NAMESPACE_NONEMPTY_REFUSED");
        await PerformAsync("選択項目の削除を準備（空フォルダーのみ）", removed, null);
        await PerformAsync("フォルダー作成を準備", null, "Empty");
        await PerformAsync("選択項目の削除を準備（空フォルダーのみ）", "Empty", null);
        if (!vm.NamespaceEntries.Select(e => e.Path).ToHashSet(StringComparer.Ordinal).SetEquals(new[] { "Archive", "Archive/work", moved })
            || vm.NamespaceEntries.Single(e => e.Path == moved).FileScope != scope)
            throw new InvalidDataException("Final verified names or scope differ.");
        Log("ANDROID_OWNER_NAMESPACE_CREATED_MOVED_CASE_RENAMED_REMOVED_NONEMPTY_REFUSED");

        async Task RefreshAsync()
        {
            await FillNamedAsync(root, "OwnerFilePasswordInput", _config.VolumePassword!, ct);
            await ClickAsync(root, "署名付きファイル一覧を表示", ct);
            await WaitAsync(() => !vm.IsBusy && vm.NamespaceEntries.Count > 0, ct);
        }
        async Task PasswordsAsync()
        {
            await FillNamedAsync(root, "OwnerFilePasswordInput", _config.VolumePassword!, ct);
            await FillNamedAsync(root, "OwnerFileSigningInput", _config.CommunicationPassword!, ct);
        }
        async Task SelectAsync(string from)
        {
            var list = await FindAsync<ListBox>(root, l => l.Name == "OwnerNamespaceList", ct);
            var entry = vm.NamespaceEntries.Single(e => e.Path == from);
            list.SetCurrentValue(SelectingItemsControl.SelectedItemProperty, entry);
            await WaitAsync(() => vm.SelectedNamespaceEntry == entry, ct);
        }
        async Task PrepareAsync(string button, string? from, string? to)
        {
            if (from is not null) await SelectAsync(from);
            if (to is not null) await FillNamedAsync(root, "OwnerNamespaceDestination", to, ct);
            await PasswordsAsync(); await ClickAsync(root, button, ct);
            await WaitAsync(() => !vm.IsBusy && vm.HasNamespaceDraft, ct);
            if (!vm.CanCancelNamespace || vm.NamespacePrepared.Length == 0 || vm.FilePassword.Length != 0 || vm.FileSigningPassword.Length != 0)
                throw new InvalidDataException("Namespace draft was not safely prepared.");
        }
        async Task PerformAsync(string button, string? from, string? to)
        {
            Log($"ANDROID_OWNER_NAMESPACE_STEP {from ?? "-"} TO {to ?? "-"}");
            await PrepareAsync(button, from, to);
            await ClickAsync(root, "確認して操作・同じ操作を再確認", ct);
            await WaitAsync(() => !vm.IsBusy && !vm.HasNamespaceDraft, ct);
            if (!vm.FileStatus.Contains("操作を確認しました", StringComparison.Ordinal)) throw new IOException("Operation not confirmed.");
            await RefreshAsync();
            if (to is not null && !vm.NamespaceEntries.Any(e => e.Path == to)
                || from is not null && vm.NamespaceEntries.Any(e => e.Path == from))
                throw new InvalidDataException("Verified name does not match operation.");
            Log("ANDROID_OWNER_NAMESPACE_STEP_CONFIRMED");
        }
    }

    private async Task PlayTwiceAsync(ShellView root, V8ReceiverSlotsViewModel vm, CancellationToken ct)
    {
        string cacheDir = AApplication.Context.CacheDir!.AbsolutePath;
        var before = Directory.GetFiles(cacheDir, "*", SearchOption.AllDirectories).ToHashSet();
        int pid = Android.OS.Process.MyPid();
        using var observer = new ViewerObserver((AApplication)AApplication.Context);
        for (int i = 1; i <= 2; i++)
        {
            await WaitAsync(() => !vm.IsBusy, ct);
            await FillNamedAsync(root, "ReceivedPreviewPasswordInput", _config.SlotPassword, ct);
            observer.Prepare();
            await ClickAsync(root, "\u7f72\u540d\u3092\u7167\u5408\u3057\u3066MP4\u3092\u958b\u304f", ct);
            var viewer = await observer.Ready.Task.WaitAsync(TimeSpan.FromSeconds(30), ct);
            var content = Field<ReadOnlyFileContent>(viewer, "_content");
            string id = Field<string>(viewer, "_id");
            var reader = content.GetType().GetFields(BindingFlags.Instance | BindingFlags.NonPublic)
                .Select(f => f.GetValue(content)).OfType<V8PinnedFileReader>().Single();
            try
            {
                await WaitAsync(() => Field<bool>(viewer, "_prepared") && Field<bool>(viewer, "_videoRenderingStarted"), ct);
                var player = Field<Android.Media.MediaPlayer>(viewer, "_player");
                await WaitAsync(() => player.IsPlaying && player.CurrentPosition > 250, ct);
                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                byte[] buffer = new byte[ReadOnlyFileContent.MaxReadBytes];
                try
                {
                    for (long offset = 0; offset < content.Length;)
                    {
                        int count = await content.ReadAsync(offset, buffer, ct);
                        if (count <= 0) throw new EndOfStreamException("Verified fixture ended early.");
                        hash.AppendData(buffer, 0, count);
                        offset += count;
                    }
                    if (Convert.ToHexString(hash.GetHashAndReset()) != _config.ExpectedSha)
                        throw new IOException("Verified video digest differs.");
                }
                finally { CryptographicOperations.ZeroMemory(buffer); }
                if (Field<bool>(viewer, "_mediaFailed") || Android.OS.Process.MyPid() != pid)
                    throw new IOException("Native playback failed or process replaced.");
                var play = Field<AButton>(viewer, "_play");
                if (_config.LockPreview && i == 1)
                {
                    // This is the ordinary signed recipient's actual native video viewer,
                    // on the separately identified, synthetic Debug-only fixture.
                    var keyguard = (Android.App.KeyguardManager?)viewer.GetSystemService(Android.Content.Context.KeyguardService)
                        ?? throw new InvalidOperationException("Missing keyguard service.");
                    var power = (Android.OS.PowerManager?)viewer.GetSystemService(Android.Content.Context.PowerService)
                        ?? throw new InvalidOperationException("Missing power service.");
                    bool Secure() => ((viewer.Window?.Attributes?.Flags ?? default)
                        & Android.Views.WindowManagerFlags.Secure) != 0;
                    if (keyguard.IsDeviceSecure || keyguard.IsKeyguardSecure || keyguard.IsKeyguardLocked
                        || !power.IsInteractive || !Secure() || !player.IsPlaying)
                        throw new IOException("Unexpected initial recipient swipe-keyguard state.");
                    Log("ANDROID_RECIPIENT_REAL_LOCK_READY");
                    bool paused = false;
                    string? last = null;
                    await WaitAsync(() =>
                    {
                        bool locked = keyguard.IsKeyguardLocked;
                        bool resumed = Field<bool>(viewer, "_resumed");
                        bool playing = player.IsPlaying;
                        string state = $"KEYGUARD={locked} INTERACTIVE={power.IsInteractive} RESUMED={resumed} PLAYING={playing} SECURE={Secure()}";
                        if (last != state) { Log("ANDROID_RECIPIENT_LOCK_OBSERVED " + state); last = state; }
                        if (!paused && !power.IsInteractive && !resumed && !playing)
                        {
                            if (!Secure() || content.Cancellation.IsCancellationRequested || Field<bool>(viewer, "_mediaFailed"))
                                throw new IOException("Sleep did not preserve private recipient viewer.");
                            paused = true;
                            Log("ANDROID_RECIPIENT_REAL_SLEEP_PAUSED");
                        }
                        return paused && !power.IsInteractive && !resumed && !playing;
                    }, ct);
                    await WaitAsync(() => power.IsInteractive && keyguard.IsKeyguardLocked
                        && !Field<bool>(viewer, "_resumed") && !player.IsPlaying, ct);
                    await Task.Delay(500, ct);
                    if (!power.IsInteractive || !keyguard.IsKeyguardLocked || Field<bool>(viewer, "_resumed")
                        || player.IsPlaying || !Secure() || Field<bool>(viewer, "_mediaFailed")
                        || Android.OS.Process.MyPid() != pid || content.Cancellation.IsCancellationRequested)
                        throw new IOException("Lock did not retain recipient viewer.");
                    Log("ANDROID_RECIPIENT_REAL_LOCKED_PAUSED DISPLAY_AWAKE");
                    await WaitAsync(() =>
                    {
                        string state = $"KEYGUARD={keyguard.IsKeyguardLocked} INTERACTIVE={power.IsInteractive} RESUMED={Field<bool>(viewer, "_resumed")} PLAYING={player.IsPlaying} SECURE={Secure()}";
                        if (last != state) { Log("ANDROID_RECIPIENT_UNLOCK_OBSERVED " + state); last = state; }
                        return power.IsInteractive && !keyguard.IsKeyguardLocked && Field<bool>(viewer, "_resumed");
                    }, ct);
                    if (player.IsPlaying || !Secure() || Field<bool>(viewer, "_mediaFailed")
                        || Android.OS.Process.MyPid() != pid || content.Cancellation.IsCancellationRequested)
                        throw new IOException("Unlock resumed or replaced recipient viewer.");
                    int beforeResume = player.CurrentPosition;
                    play.PerformClick();
                    await WaitAsync(() => player.IsPlaying && player.CurrentPosition > beforeResume + 100, ct);
                    using var after = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                    byte[] afterBuffer = new byte[ReadOnlyFileContent.MaxReadBytes];
                    try
                    {
                        for (long offset = 0; offset < content.Length;)
                        {
                            int got = await content.ReadAsync(offset, afterBuffer, ct);
                            if (got <= 0) throw new EndOfStreamException("Recipient fixture ended early after lock.");
                            after.AppendData(afterBuffer, 0, got); offset += got;
                        }
                        if (Convert.ToHexString(after.GetHashAndReset()) != _config.ExpectedSha)
                            throw new IOException("Recipient video digest differs after lock.");
                    }
                    finally { CryptographicOperations.ZeroMemory(afterBuffer); }
                    Log($"ANDROID_RECIPIENT_REAL_UNLOCK_MANUAL_UI_RESUME SAME_PID={pid} FULL_SHA={_config.ExpectedSha} SECURE");
                }
                play.PerformClick();
                await WaitAsync(() => !player.IsPlaying, ct);
                play.PerformClick();
                await WaitAsync(() => player.IsPlaying, ct);
                Log($"NATIVE_OPEN={i} FIRST_FRAME PLAY PAUSE_RESUME FULL_SHA PID={pid}");
            }
            finally
            {
                var close = Descendants(viewer.Window!.DecorView).OfType<AButton>()
                    .Single(b => b.Text == "\u9589\u3058\u308b");
                close.PerformClick();
                await observer.Destroyed.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
            }
            if (!content.Cancellation.IsCancellationRequested || reader.RetainedAuthenticatedCacheBytes != 0)
                throw new IOException("Close retained content or cache.");
            try
            {
                _ = AndroidFileViewerLauncher.Files.Get(id);
                throw new IOException("Close retained viewer registry entry.");
            }
            catch (FileNotFoundException) { }
        }
        if (Directory.GetFiles(cacheDir, "*", SearchOption.AllDirectories).Any(p => !before.Contains(p)))
            throw new IOException("Viewer created a cache file.");
    }

    // The real mobile view, automation peers and ordinary HTTPS path are
    // used; the workspace is read only to independently check the UI result.
    private async Task RunStandardLocalSlotEditAsync(ShellView root,AppServices services,V8ReceiverSlotsViewModel vm,
        V8ReceiverSlotSummary slot,CancellationToken ct)
    {
        bool active=IsActiveStandardLocalSlotEdit;
        int beforeGeneration=active?2:1, beforeCapacity=active?2:1, afterCapacity=active?1:2;
        if(!vm.CanEditUnusedSlots||slot.ActiveVolumes!=(active?1:0)||slot.MaxVolumes!=beforeCapacity)
            throw new InvalidDataException("The isolated StandardLocal slot is absent.");
        var workspace=Field<V8ReceiverSlotWorkspace>(vm,"_workspace");
        if(!workspace.CanEditSlot(slot)||(active&&!workspace.CanEditActiveSlots))
            throw new InvalidDataException("Exact active-edit capability missing.");
        var old=await workspace.ReadAsync(slot.SlotId,ct)??throw new InvalidDataException("Signed original slot absent.");
        if(old.Policy.Generation!=beforeGeneration||Convert.ToHexString(SHA256.HashData(old.SlotEncryptionPublicKey))!=_config.ExpectedSha)
            throw new InvalidDataException("Original signed slot differs from the independently supplied digest.");
        await ClickAsync(root,"スロットを編集",ct,b=>Equals(b.CommandParameter,slot));
        await WaitAsync(()=>vm.IsEditingSlot&&!vm.IsBusy,ct);
        if(root.GetVisualDescendants().OfType<TextBox>().Any(b=>b.IsEffectivelyVisible&&b.PlaceholderText=="受け取り専用パスワード"))
            throw new InvalidDataException("Slot password rotation must not appear in the edit view.");
        await FillAsync(root,"所有者の公開連絡先カード（JSON）",_config.OwnerCard,ct);
        await FillAsync(root,"別経路で確認した所有者 ID",_config.OwnerAccount,ct);
        await FillAsync(root,"別経路で確認した署名フィンガープリント",_config.OwnerFingerprint,ct);
        await ClickAsync(root,"この所有者を確認して追加",ct);
        await WaitAsync(()=>vm.Owners.Count==1&&!vm.IsBusy,ct);
        await FillAsync(root,"ボリュームの上限（1〜1024）",afterCapacity.ToString(System.Globalization.CultureInfo.InvariantCulture),ct);
        await FillAsync(root,"V8 通信用パスワード（署名用）",_config.CommunicationPassword!,ct);
        await ClickAsync(root,"変更後の所有者・上限を確認して更新",ct);
        await WaitAsync(()=>!vm.IsEditingSlot&&!vm.IsBusy&&vm.Status.Contains("署名済み内容を照合しました",StringComparison.Ordinal),ct);
        var updated=await workspace.ReadAsync(slot.SlotId,ct)??throw new InvalidDataException("Signed updated slot absent.");
        bool exactOwner=active
            ? updated.Policy.Owners.Count==1&&updated.Policy.Owners[0].UserId==_config.OwnerAccount
                &&updated.Policy.Owners[0].Fingerprint==_config.OwnerFingerprint
            : updated.Policy.Owners.SequenceEqual(old.Policy.Owners);
        if(updated.Policy.Generation!=beforeGeneration+1||updated.Policy.MaxVolumes!=afterCapacity
            ||!updated.SlotEncryptionPublicKey.SequenceEqual(old.SlotEncryptionPublicKey)||!updated.Policy.DerivationSalt.SequenceEqual(old.Policy.DerivationSalt)
            ||updated.Policy.DerivationVersion!=old.Policy.DerivationVersion||!exactOwner
            ||vm.CommunicationPassphrase!=""||vm.SlotPassphrase!=""||vm.SlotConfirmation!="")
            throw new InvalidDataException("Edited signed slot or password lifetime differs.");
        Log(active?"ANDROID_STANDARD_LOCAL_ACTIVE_SLOT_EDIT_SIGNED_READBACK_SAME_KEM":"ANDROID_STANDARD_LOCAL_UNUSED_SLOT_EDIT_SIGNED_READBACK_SAME_KEM");
        await Task.Delay(1500,ct); // Allow the dedicated native fixture to capture the edited view.
        await ClickAsync(root,"<",ct);
        await WaitAsync(()=>services.Navigation.Current is VolumesViewModel,ct);
        await ClickAsync(root,"ログアウト",ct);
        await WaitAsync(()=>services.Navigation.Current is LoginViewModel or ConnectViewModel,ct);
        Log(active?"ANDROID_STANDARD_LOCAL_ACTIVE_SLOT_EDIT_UI_PASS_LOGOUT":"ANDROID_STANDARD_LOCAL_UNUSED_SLOT_EDIT_UI_PASS_LOGOUT");
    }

    private static void Log(string message) => Android.Util.Log.Info(Tag, message);

    private static async Task WaitAsync(Func<bool> condition, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(20));
        while (!condition()) await Task.Delay(50, timeout.Token);
    }

    private static async Task<T> FindAsync<T>(Control root, Func<T, bool> matches, CancellationToken ct) where T : Control
    {
        T? result = null;
        await WaitAsync(() =>
        {
            var found = root.GetVisualDescendants().OfType<T>()
                .Where(c => c.IsEffectivelyVisible && c.IsEffectivelyEnabled && matches(c)).ToArray();
            if (found.Length > 1) throw new InvalidOperationException("Multiple visible test controls.");
            result = found.SingleOrDefault();
            return result is not null;
        }, ct);
        return result!;
    }

    private static async Task FillAsync(Control root, string placeholder, string value, CancellationToken ct)
    {
        var box = await FindAsync<TextBox>(root, b => b.PlaceholderText == placeholder, ct);
        box.SetCurrentValue(TextBox.TextProperty, value);
    }

    private static async Task FillNamedAsync(Control root, string name, string value, CancellationToken ct)
    {
        var box = await FindAsync<TextBox>(root, b => b.Name == name, ct);
        box.SetCurrentValue(TextBox.TextProperty, value);
    }

    private static async Task ClickAsync(Control root, string label, CancellationToken ct, Func<Button, bool>? extra = null)
    {
        var button = await FindAsync<Button>(root, b => Equals(b.Content, label) && (extra?.Invoke(b) ?? true), ct);
        new ButtonAutomationPeer(button).Invoke();
    }

    private static T Field<T>(object instance, string name)
        => (T)(instance.GetType().GetField(name, BindingFlags.Instance | BindingFlags.NonPublic)?.GetValue(instance)
            ?? throw new InvalidOperationException("Missing native fixture observation: " + name));

    private static IEnumerable<AView> Descendants(AView view)
    {
        yield return view;
        if (view is AViewGroup group)
            for (int i = 0; i < group.ChildCount; i++)
                if (group.GetChildAt(i) is { } child)
                    foreach (var nested in Descendants(child)) yield return nested;
    }

    private sealed class ViewerObserver : Java.Lang.Object, AApplication.IActivityLifecycleCallbacks
    {
        private readonly AApplication _app;
        public TaskCompletionSource<StreamingViewerActivity> Ready { get; private set; } = null!;
        public TaskCompletionSource Destroyed { get; private set; } = null!;
        public ViewerObserver(AApplication app) { _app = app; app.RegisterActivityLifecycleCallbacks(this); }
        public void Prepare()
        {
            Ready = new(TaskCreationOptions.RunContinuationsAsynchronously);
            Destroyed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        }
        public void OnActivityResumed(AActivity activity)
        { if (activity is StreamingViewerActivity viewer) Ready?.TrySetResult(viewer); }
        public void OnActivityDestroyed(AActivity activity)
        { if (activity is StreamingViewerActivity) Destroyed?.TrySetResult(); }
        public void OnActivityCreated(AActivity activity, Android.OS.Bundle? state) { }
        public void OnActivityStarted(AActivity activity) { }
        public void OnActivityPaused(AActivity activity) { }
        public void OnActivityStopped(AActivity activity) { }
        public void OnActivitySaveInstanceState(AActivity activity, Android.OS.Bundle state) { }
        protected override void Dispose(bool disposing)
        { if (disposing) _app.UnregisterActivityLifecycleCallbacks(this); base.Dispose(disposing); }
    }
}
