using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Automation.Peers;
using Avalonia.Threading;
using CistaNAS.Client.Api;
using CistaNAS.Client.ViewModels;
using CistaNAS.Client.Views;
using CistaNAS.Shared.Crypto.V8;
using Xunit;

namespace CistaNAS.Tests;

public sealed class V8PgWindowsGuiWriterFactAttribute : FactAttribute
{
    public V8PgWindowsGuiWriterFactAttribute()
    {
        if (!OperatingSystem.IsWindows() ||
            string.IsNullOrEmpty(Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_ORIGIN")) ||
            string.IsNullOrEmpty(Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_CA")))
            Skip = "Requires an explicitly configured disposable stock PG/SeaweedFS HTTPS fixture and native Dokan.";
    }
}

public sealed partial class V8NamedSequentialOwnerReopenHttpsTests
{
    [V8PgWindowsGuiWriterFact]
    [Trait("Category", "RequiresDokan")]
    public async Task PostgreSqlNormalWindowsGuiMountCreatesSparseFileAndRemounts()
    {
        Assert.True(OperatingSystem.IsWindows());
        static string Required(string key) => Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_" + key)
            ?? throw new InvalidOperationException("Missing isolated PG GUI fixture: " + key);
        var origin = new Uri(Required("ORIGIN"));
        Assert.True(origin.IsLoopback && origin.Scheme == "https");
        using var ca = X509Certificate2.CreateFromPem(File.ReadAllText(Required("CA")));
        byte[] volumePassword = Convert.FromBase64String(Required("VOLUME_PASSWORD"));
        byte[] communicationPassword = Convert.FromBase64String(Required("COMMUNICATION_PASSWORD"));
        const int size = 1048576 + 37;
        byte[] patch = Enumerable.Range(0, 8192).Select(i => (byte)(i * 19 + 11)).ToArray();
        byte[] oracle = new byte[size];
        patch.CopyTo(oracle, 0);
        patch.CopyTo(oracle, size - patch.Length);
        string user = Required("OWNER");
        using var stop = new CancellationTokenSource(TimeSpan.FromMinutes(3));
        try
        {
            await UseWindowsStockPgGuiAsync(new(origin, user, Required("LOGIN_PASSWORD"),
                Guid.Parse(Required("DEPLOYMENT")), Guid.Parse(Required("VOLUME")),
                new V8SlotSignerPin(user, Required("FINGERPRINT")), "pg-native-gui-sparse.bin",
                volumePassword, communicationPassword, patch, size - patch.Length,
                SHA256.HashData(oracle), size, stop.Token), ca);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(volumePassword);
            CryptographicOperations.ZeroMemory(communicationPassword);
        }
    }

    private static async Task UseWindowsStockPgGuiAsync(GuiMountFixture fixture, X509Certificate2 ca)
    {
        // Refuse every already-assigned drive, including not-ready and protected
        // drives. Only an otherwise unused T-Z drive can be touched.
        var occupied = DriveInfo.GetDrives().Select(d => d.Name[..1]).ToHashSet(StringComparer.OrdinalIgnoreCase);
        string letter = Enumerable.Range('T', 'Z' - 'T' + 1).Reverse()
            .Select(c => ((char)c).ToString()).First(c => !occupied.Contains(c));
        string mount = letter + @":\";
        Assert.False(Directory.Exists(mount));
        using var uiDone = new CancellationTokenSource();
        MainViewModel? model = null;
        MainWindow? main = null;
        V8OwnerVolumesWindow? window = null;
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var ui = new Thread(() =>
        {
            try
            {
                AppBuilder.Configure<CistaNAS.Client.App>().UsePlatformDetect().SetupWithoutStarting();
                ready.TrySetResult();
                Dispatcher.UIThread.MainLoop(uiDone.Token);
            }
            catch (Exception ex) { ready.TrySetException(ex); }
        }) { IsBackground = true };
        ui.SetApartmentState(ApartmentState.STA);
        ui.Start();
        try
        {
            await ready.Task.WaitAsync(TimeSpan.FromSeconds(20), fixture.Stop);
            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                model = new MainViewModel(uri => new HttpClient(CreateHandler()) { BaseAddress = uri },
                    connectV8: (uri, token) => new CistaNasV8SigningIdentityClient(uri, token, CreateHandler()));
                main = new MainWindow { DataContext = model };
                main.Show();
                main.FindControl<TextBox>("MainServerUrl")!.Text = fixture.Origin.AbsoluteUri;
                Click(main, "MainConnect");
            });
            await WaitAsync("main connect", () => model!.InitializeCommand.ExecutionTask?.IsCompletedSuccessfully == true && model.HasUsers);
            await LoginAsync();
            string path = Path.Combine(mount, fixture.RelativePath);
            for (int iteration = 0; iteration < 3; iteration++)
            {
                if (iteration == 2) await LoginAsync();
                await Dispatcher.UIThread.InvokeAsync(() =>
                {
                    Assert.False(Directory.Exists(mount));
                    window!.FindControl<ListBox>("VolumeIds")!.SelectedItem = fixture.VolumeId;
                    window.FindControl<TextBox>("DriveLetter")!.Text = letter + ":";
                    var password = window.FindControl<TextBox>("DriveVolumePassword")!;
                    var communication = window.FindControl<TextBox>("DriveCommunicationPassword")!;
                    Assert.True(communication.IsVisible);
                    Assert.Equal('*', password.PasswordChar);
                    Assert.Equal('*', communication.PasswordChar);
                    password.Text = Encoding.UTF8.GetString(fixture.VolumePassword);
                    communication.Text = Encoding.UTF8.GetString(fixture.CommunicationPassword);
                    Assert.Equal("読み書きドライブを開く", window.FindControl<Button>("MountDrive")!.Content);
                    Click(window, "MountDrive");
                });
                await WaitAsync("native writable attach", () =>
                    window!.FindControl<SelectableTextBlock>("DriveMountStatus")!.Text?.StartsWith("読み書き:", StringComparison.Ordinal) == true);
                Assert.Equal("CistaNAS V8", new DriveInfo(letter).VolumeLabel);
                await Dispatcher.UIThread.InvokeAsync(() =>
                {
                    Assert.True(string.IsNullOrEmpty(window!.FindControl<TextBox>("DriveVolumePassword")!.Text));
                    Assert.True(string.IsNullOrEmpty(window.FindControl<TextBox>("DriveCommunicationPassword")!.Text));
                });
                if (iteration == 0)
                {
                    using var file = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
                    file.SetLength(fixture.Size);
                    file.Position = fixture.Offset;
                    file.Write(fixture.Patch);
                    file.Position = 0;
                    file.Write(fixture.Patch);
                    file.Flush(flushToDisk: true);
                }
                await using (var file = File.OpenRead(path))
                {
                    Assert.Equal(fixture.Size, file.Length);
                    byte[] sha = await SHA256.HashDataAsync(file, fixture.Stop);
                    Assert.Equal(fixture.ExpectedSha, sha);
                    Console.WriteLine($"V8_PG_NORMAL_GUI_NATIVE_G1_SHA {Convert.ToHexString(sha)} ITERATION={iteration} BYTES={file.Length}");
                }
                if (iteration == 0)
                {
                    await Dispatcher.UIThread.InvokeAsync(() => Click(window!, "UnmountDrive"));
                    await WaitAsync("explicit detach", () => window!.FindControl<SelectableTextBlock>("DriveMountStatus")!.Text == "解除処理を終了しました。");
                }
                else if (iteration == 1)
                {
                    await Dispatcher.UIThread.InvokeAsync(() => window!.Close());
                    await WaitAsync("owner dialog close", () => !window!.IsVisible);
                    await WaitDetachedAsync(fixture.Stop);
                    await Dispatcher.UIThread.InvokeAsync(() => Click(main!, "MainLogout"));
                    await WaitAsync("main logout", () => !model!.IsLoggedIn && !model.IsBusy
                        && model.CurrentV8OwnerSession is null && string.IsNullOrEmpty(model.Password));
                    Console.WriteLine("V8_NORMAL_MAIN_DIALOG_CLOSE_LOGOUT_NATIVE_DETACH");
                }
                else
                {
                    Task? signout = null;
                    await Dispatcher.UIThread.InvokeAsync(() => { signout = model!.LogoutCommand.ExecuteAsync(null); });
                    await signout!;
                    await WaitAsync("active session logout", () => !window!.IsVisible && !model!.IsLoggedIn
                        && !model.IsBusy && model.CurrentV8OwnerSession is null && string.IsNullOrEmpty(model.Password));
                    Console.WriteLine("V8_NORMAL_MAIN_ACTIVE_SESSION_LOGOUT_DETACH");
                }
                await WaitDetachedAsync(fixture.Stop);
                Console.WriteLine($"V8_PG_NORMAL_GUI_NATIVE_G1_DETACHED {iteration}");
            }
            Console.WriteLine("V8_PG_NORMAL_GUI_WINDOWS_DOKAN_STRICT");
        }
        finally
        {
            try
            {
                if (model is not null) await Dispatcher.UIThread.InvokeAsync(model.EndV8ReceiverSession);
                if (window is not null) await Dispatcher.UIThread.InvokeAsync(() => { if (window.IsVisible) window.Close(); });
                if (main is not null) await Dispatcher.UIThread.InvokeAsync(() => { if (main.IsVisible) main.Close(); });
                // Never force-unmount an unknown drive or delete any mount contents.
                using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(30));
                await WaitDetachedAsync(cleanup.Token);
            }
            finally { uiDone.Cancel(); }
        }

        // Only the isolated generated CA is trusted; standard TLS hostname
        // and certificate chain validation still apply, no system trust changes.
        SocketsHttpHandler CreateHandler()
        {
            var policy = new X509ChainPolicy
            {
                TrustMode = X509ChainTrustMode.CustomRootTrust,
                RevocationMode = X509RevocationMode.NoCheck,
                VerificationFlags = X509VerificationFlags.NoFlag
            };
            policy.CustomTrustStore.Add(ca);
            var handler = new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false, UseCookies = false };
            handler.SslOptions.CertificateChainPolicy = policy;
            return handler;
        }

        async Task LoginAsync()
        {
            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                main!.FindControl<TextBox>("MainUsername")!.Text = fixture.UserName;
                var password = main.FindControl<TextBox>("MainPassword")!;
                Assert.Equal('*', password.PasswordChar);
                password.Text = fixture.LoginPassword;
                Click(main, "MainLogin");
            });
            await WaitAsync("main verified strict login", () => model!.IsLoggedIn && !model.IsBusy
                && model.CanManageV8OwnerVolumes
                && model.CurrentV8OwnerSession is { Client.IsVerifiedNormalWriterSession: true, Client.RequiresSignedOwnerVolumeProof: true });
            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                Assert.True(model!.IsV8LimitedControlPlane);
                Assert.False(model.IsV8NormalReadOnly);
                Assert.True(main!.FindControl<TextBlock>("MainV8VolumeHome")!.IsVisible);
                Assert.False(main.FindControl<ListBox>("MainLegacyVolumes")!.IsVisible);
                Click(main, "MainV8OwnerVolumes");
            });
            await WaitAsync("owner dialog", () => (window = main!.OwnedWindows.OfType<V8OwnerVolumesWindow>().SingleOrDefault())?.IsVisible == true);
            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                Assert.NotEqual(IntPtr.Zero, window!.TryGetPlatformHandle()!.Handle);
                Assert.Equal(main, window.Owner);
                window.FindControl<TextBox>("Deployment")!.Text = fixture.DeploymentId.ToString("D");
                window.FindControl<TextBox>("Fingerprint")!.Text = fixture.Pin.Fingerprint;
                Click(window, "Verify");
            });
            await WaitAsync("owner volume list", () => window!.FindControl<ListBox>("VolumeIds")!.ItemsSource?.Cast<object>().Contains(fixture.VolumeId) == true);
            Console.WriteLine("V8_NORMAL_MAIN_CONNECT_LOGIN_OWNER_DIALOG VERIFIED_HTTPS");
        }

        async Task WaitAsync(string step, Func<bool> predicate)
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(fixture.Stop);
            limit.CancelAfter(TimeSpan.FromSeconds(60));
            try
            {
                while (!await Dispatcher.UIThread.InvokeAsync(predicate)) await Task.Delay(25, limit.Token);
            }
            catch (OperationCanceledException) when (!fixture.Stop.IsCancellationRequested)
            {
                var status = await Dispatcher.UIThread.InvokeAsync(() => window?.FindControl<TextBlock>("Status")?.Text);
                throw new TimeoutException($"Isolated Windows GUI {step}: {status}");
            }
        }
        async Task WaitDetachedAsync(CancellationToken stop)
        {
            while (DriveInfo.GetDrives().Any(d => d.Name.StartsWith(letter + ":", StringComparison.OrdinalIgnoreCase)))
                await Task.Delay(100, stop);
        }
        static void Click(Window view, string name)
        {
            var button = view.FindControl<Button>(name)!;
            Assert.True(button.IsEffectivelyEnabled && button.IsEffectivelyVisible);
            new ButtonAutomationPeer(button).Invoke();
        }
    }
}
