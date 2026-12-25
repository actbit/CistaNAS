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
        string SlotPassword, string ExpectedSha);
    private readonly Config _config;
    private readonly Uri _origin;
    private readonly byte[] _certificate;
    private AndroidUiFixture(Config config)
    {
        _config = config;
        _origin = new Uri(config.Origin, UriKind.Absolute);
        _certificate = Convert.FromBase64String(config.Certificate);
        if (_origin.Scheme != Uri.UriSchemeHttps || _origin.Host != "127.0.0.1" ||
            _origin.AbsolutePath != "/" || _origin.UserInfo.Length != 0 ||
            _origin.Query.Length != 0 || _origin.Fragment.Length != 0 ||
            _origin.Port < 1024 || config.Username != "other-fixture" ||
            config.LoginPassword != "Synthetic-fixture-Password-8!" ||
            config.SlotPassword != "recipient-slot-fixture-only" ||
            Convert.ToHexString(SHA256.HashData(_certificate)) != config.CertificateSha256 ||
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
                return false;
            using var trust = X509CertificateLoader.LoadCertificate(_certificate);
            using var chain = new X509Chain();
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.Add(trust);
            chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            return chain.Build(peer);
        };
        return new LoopbackOnlyHandler(this, handler);
    }

    private sealed class LoopbackOnlyHandler(AndroidUiFixture fixture, HttpMessageHandler transport)
        : DelegatingHandler(transport)
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (!fixture.SameOrigin(request.RequestUri))
                throw new InvalidOperationException("Fixture transport refuses other origins.");
            return base.SendAsync(request, ct);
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
        string stage = "connect";
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(3));
        var ct = deadline.Token;
        try
        {
            await WaitAsync(() => services.Navigation.Current is ConnectViewModel, ct);
            await ClickAsync(root, "RAMプレビュー設定", ct);
            await WaitAsync(() => services.Navigation.Current is PreviewSettingsViewModel, ct);
            await WaitAsync(() => root.GetVisualDescendants().OfType<TextBox>().Any(x => x.Name == "ImageFileInput"), ct);
            var inputs = root.GetVisualDescendants().OfType<TextBox>().Where(x => x.Name?.EndsWith("Input") == true)
                .ToDictionary(x => x.Name!);
            inputs["ImageFileInput"].Text = "16";
            inputs["ImageDecodedInput"].Text = "64";
            inputs["TextSizeInput"].Text = "256";
            inputs["TotalInput"].Text = "128";
            await ClickAsync(root, "保存", ct);
            if (services.PreviewBudget.Limits != new CistaNAS.Shared.Media.BufferedPreviewLimits(16, 64, 256, 128)
                || CistaNAS.Shared.Media.BufferedPreviewLimits.Load(new AndroidAppSettings().PreviewLimitsJson,
                    CistaNAS.Shared.Media.BufferedPreviewLimits.MobileDefault) != services.PreviewBudget.Limits)
                throw new InvalidOperationException("Android settings save");
            await ClickAsync(root, "既定値に戻す", ct);
            if (services.PreviewBudget.Limits != CistaNAS.Shared.Media.BufferedPreviewLimits.MobileDefault)
                throw new InvalidOperationException("Android settings reset");
            if (!services.Navigation.GoBack()) throw new InvalidOperationException("settings return");
            await WaitAsync(() => services.Navigation.Current is ConnectViewModel, ct);
            Log("ANDROID_PREVIEW_SETTINGS_UI_SAVE_RESET_PASS");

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
