using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Automation.Peers;
using Avalonia.Threading;
using CistaNAS.Client.ViewModels;
using CistaNAS.Client.Views;
using CistaNAS.FileSystem.Fuse;
using CistaNAS.Shared.Crypto.V8;
using Xunit;

namespace CistaNAS.Tests;

public sealed class V8NormalGuiWriterFactAttribute : FactAttribute
{
    public V8NormalGuiWriterFactAttribute()
    {
        if (!OperatingSystem.IsLinux() || !File.Exists("/dev/fuse")
            || string.IsNullOrEmpty(Environment.GetEnvironmentVariable("CISTANAS_QA_V8_GUI_WRITER_TLS_PFX"))
            || string.IsNullOrEmpty(Environment.GetEnvironmentVariable("CISTANAS_QA_V8_PROGRAM_DLL")))
            Skip = "Requires the Linux GUI, native FUSE and isolated stock TLS writer fixture.";
    }
}

public sealed class V8PgNormalGuiWriterFactAttribute : FactAttribute
{
    public V8PgNormalGuiWriterFactAttribute()
    {
        if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_ORIGIN")))
            Skip = "Requires the isolated running PostgreSQL/SeaweedFS stock HTTPS fixture.";
    }
}

public sealed partial class V8NamedSequentialOwnerReopenHttpsTests
{
    [V8NormalGuiWriterFact]
    public Task NormalHttpsWriterGuiMountsEditsUnmountsAndReopensVerifiedG4()
        => VerifyAsync(second: false, initialStream: true, initialOverlay: true, initialSameMount: true, initialCloseOnly: true,
            resolvedStreams: true, normalHttpsWriterProgram: true, normalGui: UseNormalGuiMountAsync);

    [V8PgNormalGuiWriterFact]
    public async Task PostgreSqlNormalGuiMountCreatesSparseFileAndRemounts()
    {
        Assert.True(OperatingSystem.IsLinux() && File.Exists("/dev/fuse"));
        static string Required(string key) => Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_" + key)
            ?? throw new InvalidOperationException("Missing isolated PG GUI fixture: " + key);
        var origin = new Uri(Required("ORIGIN"));
        Assert.True(origin.IsLoopback && origin.Scheme == "https");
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
            await UseGuiMountAsync(new(origin, user, Required("LOGIN_PASSWORD"),
                Guid.Parse(Required("DEPLOYMENT")), Guid.Parse(Required("VOLUME")),
                new V8SlotSignerPin(user, Required("FINGERPRINT")), "pg-native-gui-sparse.bin",
                volumePassword, communicationPassword, patch, size - patch.Length,
                SHA256.HashData(oracle), size, stop.Token), createNew: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(volumePassword);
            CryptographicOperations.ZeroMemory(communicationPassword);
        }
    }

    private sealed record GuiMountFixture(Uri Origin, string UserName, string LoginPassword,
        Guid DeploymentId, Guid VolumeId, V8SlotSignerPin Pin, string RelativePath,
        byte[] VolumePassword, byte[] CommunicationPassword, byte[] Patch, int Offset,
        byte[] ExpectedSha, int Size, CancellationToken Stop);

    private static Task UseNormalGuiMountAsync(NormalGuiMountCase fixture)
        => UseGuiMountAsync(new(fixture.Origin, fixture.UserName, fixture.LoginPassword,
            fixture.Identity.DeploymentId, fixture.VolumeId, fixture.Pin, fixture.RelativePath,
            fixture.VolumePassword, fixture.CommunicationPassword, fixture.Patch, fixture.Offset,
            fixture.ExpectedSha, fixture.Size, fixture.Stop), createNew: false);

    private static async Task UseGuiMountAsync(GuiMountFixture fixture, bool createNew)
    {
        Assert.True(V8LinuxPackagedReadOnlySession.HasQualifiedPackagedWriterBridge);
        using var uiDone = new CancellationTokenSource();
        MainViewModel? model = null;
        MainWindow? main = null;
        var appReady = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var ui = new Thread(() =>
        {
            try
            {
                AppBuilder.Configure<CistaNAS.Client.App>().UsePlatformDetect().SetupWithoutStarting();
                appReady.TrySetResult();
                Dispatcher.UIThread.MainLoop(uiDone.Token);
            }
            catch (Exception ex) { appReady.TrySetException(ex); }
        }) { IsBackground = true };
        ui.Start();
        var mount = Directory.CreateTempSubdirectory("qa-v8-gui-writer ");
        File.SetUnixFileMode(mount.FullName, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        V8OwnerVolumesWindow? window = null;
        try
        {
            await appReady.Task.WaitAsync(TimeSpan.FromSeconds(20), fixture.Stop);
            // Ordinary product MainWindow with its production HTTPS client.
            // The isolated stock server certificate is trusted by this test's
            // process CA bundle; no alternate transport or imported token.
            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                model = new MainViewModel();
                main = new MainWindow { DataContext = model };
                main.Show();
                main.FindControl<TextBox>("MainServerUrl")!.Text = fixture.Origin.AbsoluteUri;
                Invoke(main, "MainConnect");
            });
            await WaitAsync("main connect", () => model!.InitializeCommand.ExecutionTask?.IsCompletedSuccessfully == true
                && model.HasUsers);
            await LoginAndOpenOwnerAsync();
            string local = Path.Combine(mount.FullName, fixture.RelativePath);
            for (int iteration = 0; iteration < 3; iteration++)
            {
                if (iteration == 2) await LoginAndOpenOwnerAsync();
                await Dispatcher.UIThread.InvokeAsync(() =>
                {
                    window!.FindControl<ListBox>("VolumeIds")!.SelectedItem = fixture.VolumeId;
                    window.FindControl<TextBox>("LinuxMountFolder")!.Text = mount.FullName;
                    var password = window.FindControl<TextBox>("LinuxMountPassword")!;
                    var communication = window.FindControl<TextBox>("LinuxMountCommunication")!;
                    Assert.True(communication.IsVisible);
                    Assert.Equal('*', password.PasswordChar);
                    Assert.Equal('*', communication.PasswordChar);
                    password.Text = Encoding.UTF8.GetString(fixture.VolumePassword);
                    communication.Text = Encoding.UTF8.GetString(fixture.CommunicationPassword);
                    Assert.Equal("読み書きでマウント", window.FindControl<Button>("MountLinux")!.Content);
                    Click(window, "MountLinux");
                    Assert.True(string.IsNullOrEmpty(password.Text));
                    Assert.True(string.IsNullOrEmpty(communication.Text));
                });
                await WaitAsync($"native writable attach {iteration}", () => window.FindControl<TextBlock>("Status")!.Text == "読み書きでマウントしました。");
                Assert.Equal(0, await MountpointAsync(mount.FullName));
                if (iteration == 0)
                {
                    using var file = File.OpenHandle(local, createNew ? FileMode.CreateNew : FileMode.Open,
                        FileAccess.ReadWrite, FileShare.ReadWrite);
                    RandomAccess.Write(file, fixture.Patch, fixture.Offset);
                    if (createNew) RandomAccess.Write(file, fixture.Patch, 0);
                    RandomAccess.FlushToDisk(file);
                }
                await using (var file = File.OpenRead(local))
                {
                    Assert.Equal(fixture.Size, file.Length);
                    byte[] sha = await SHA256.HashDataAsync(file, fixture.Stop);
                    Assert.Equal(fixture.ExpectedSha, sha);
                    Console.WriteLine($"{(createNew ? "V8_PG_NORMAL_GUI_NATIVE_G1_SHA" : "V8_NORMAL_GUI_NATIVE_G4_SHA")} {Convert.ToHexString(sha)} ITERATION={iteration} BYTES={file.Length}");
                }
                if (iteration == 0)
                {
                    await Dispatcher.UIThread.InvokeAsync(() => Click(window, "UnmountLinux"));
                    await WaitAsync("explicit detach", () => window.FindControl<TextBlock>("Status")!.Text == "読み書きマウントを解除しました。"
                        && window.FindControl<Button>("MountLinux")!.IsEffectivelyEnabled);
                }
                else if (iteration == 1)
                {
                    // The owned modal closes by the actual user action.
                    // Then the main window's real logout button is accessible.
                    await Dispatcher.UIThread.InvokeAsync(() => window.Close());
                    await WaitAsync("owner dialog close", () => !window.IsVisible);
                    while (await MountpointAsync(mount.FullName) != 32) await Task.Delay(25, fixture.Stop);
                    await Dispatcher.UIThread.InvokeAsync(() => Invoke(main!, "MainLogout"));
                    await WaitAsync("main logout", () => !model!.IsLoggedIn && !model.IsBusy
                        && model.CurrentV8OwnerSession is null && string.IsNullOrEmpty(model.Password));
                    Console.WriteLine("V8_NORMAL_MAIN_DIALOG_CLOSE_LOGOUT_NATIVE_DETACH");
                }
                else
                {
                    // Exercise real session teardown while the native mount is
                    // active as well. The modal intentionally prevents a user
                    // clicking the main logout button, so use the same actual
                    // logout command for the session-cancellation boundary.
                    Task? signout = null;
                    await Dispatcher.UIThread.InvokeAsync(() => { signout = model!.LogoutCommand.ExecuteAsync(null); });
                    await signout!;
                    await WaitAsync("active session logout closes dialog", () => !window!.IsVisible && !model!.IsLoggedIn
                        && !model.IsBusy && model.CurrentV8OwnerSession is null && string.IsNullOrEmpty(model.Password));
                    Console.WriteLine("V8_NORMAL_MAIN_ACTIVE_SESSION_LOGOUT_DETACH");
                }
                while (await MountpointAsync(mount.FullName) != 32) await Task.Delay(25, fixture.Stop);
                Console.WriteLine($"{(createNew ? "V8_PG_NORMAL_GUI_NATIVE_G1_DETACHED" : "V8_NORMAL_GUI_NATIVE_G4_DETACHED")} {iteration}");
            }
        }
        finally
        {
            try
            {
                if (model is not null) await Dispatcher.UIThread.InvokeAsync(model.EndV8ReceiverSession);
                if (window is not null) await Dispatcher.UIThread.InvokeAsync(() => { if (window.IsVisible) window.Close(); });
                if (main is not null) await Dispatcher.UIThread.InvokeAsync(() => { if (main.IsVisible) main.Close(); });
                // Only remove this independently generated empty mount point,
                // never recursively walk the mounted drive.
                using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(15));
                while (await MountpointAsync(mount.FullName) != 32)
                    await Task.Delay(50, cleanup.Token);
                mount.Delete(recursive: false);
            }
            finally { uiDone.Cancel(); }
        }

        async Task LoginAndOpenOwnerAsync()
        {
            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                main!.FindControl<TextBox>("MainUsername")!.Text = fixture.UserName;
                var password = main.FindControl<TextBox>("MainPassword")!;
                Assert.Equal('*', password.PasswordChar);
                password.Text = fixture.LoginPassword;
                Invoke(main, "MainLogin");
            });
            await WaitAsync("main verified login", () => model!.IsLoggedIn && !model.IsBusy && model.CanManageV8OwnerVolumes
                && model.CurrentV8OwnerSession is { Client.IsVerifiedNormalWriterSession: true, LinuxMount.IsWritable: true });
            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                Assert.True(model!.IsV8LimitedControlPlane);
                Assert.False(model.IsV8NormalReadOnly);
                Assert.True(main!.FindControl<TextBlock>("MainV8VolumeHome")!.IsVisible);
                Assert.False(main.FindControl<ListBox>("MainLegacyVolumes")!.IsVisible);
                Invoke(main!, "MainV8OwnerVolumes");
            });
            await WaitAsync("main opens actual owner dialog", () => (window = main!.OwnedWindows.OfType<V8OwnerVolumesWindow>().SingleOrDefault())?.IsVisible == true);
            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                Assert.NotEqual(IntPtr.Zero, window!.TryGetPlatformHandle()!.Handle);
                Assert.Equal(main, window.Owner);
                window.FindControl<TextBox>("Deployment")!.Text = fixture.DeploymentId.ToString("D");
                window.FindControl<TextBox>("Fingerprint")!.Text = fixture.Pin.Fingerprint;
                Click(window, "Verify");
            });
            Console.WriteLine("V8_NORMAL_MAIN_CONNECT_LOGIN_OWNER_DIALOG VERIFIED_HTTPS");
            await WaitAsync("owner volume list", () => window.FindControl<ListBox>("VolumeIds")!.ItemsSource?.Cast<object>()
                .Contains(fixture.VolumeId) == true);
        }

        async Task WaitAsync(string step, Func<bool> predicate)
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(fixture.Stop);
            limit.CancelAfter(TimeSpan.FromMinutes(2));
            try
            {
                while (!await Dispatcher.UIThread.InvokeAsync(predicate))
                {
                    string? mountStatus = await Dispatcher.UIThread.InvokeAsync(() =>
                        window?.FindControl<TextBlock>("Status")?.Text);
                    if (mountStatus?.StartsWith("マウントまたは解除を確認できません。", StringComparison.Ordinal) == true)
                        throw new IOException($"GUI {step} failed: {mountStatus}");
                    await Task.Delay(25, limit.Token);
                }
            }
            catch (OperationCanceledException) when (!fixture.Stop.IsCancellationRequested)
            {
                // Only the generated fixture's public UI status, never password text.
                string? status = await Dispatcher.UIThread.InvokeAsync(() => window?.FindControl<TextBlock>("Status")?.Text);
                throw new TimeoutException($"GUI {step} did not complete: {status}");
            }
        }
        static void Invoke(Window view, string name)
        {
            var button = view.FindControl<Button>(name)!;
            Assert.True(button.IsEffectivelyEnabled && button.IsEffectivelyVisible);
            new ButtonAutomationPeer(button).Invoke();
        }
        static void Click(Window view, string name)
        {
            var button = view.FindControl<Button>(name)!;
            Assert.True(button.IsEffectivelyEnabled);
            button.RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
        }
        static async Task<int> MountpointAsync(string path)
        {
            var start = new ProcessStartInfo("mountpoint") { UseShellExecute = false };
            start.ArgumentList.Add("-q"); start.ArgumentList.Add(path);
            using var process = Process.Start(start)!;
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            await process.WaitForExitAsync(timeout.Token);
            return process.ExitCode;
        }
    }
}
