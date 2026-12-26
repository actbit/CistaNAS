using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Threading;
using CistaNAS.Client.ViewModels;
using CistaNAS.Client.Views;
using CistaNAS.FileSystem.Fuse;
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

public sealed partial class V8NamedSequentialOwnerReopenHttpsTests
{
    [V8NormalGuiWriterFact]
    public Task NormalHttpsWriterGuiMountsEditsUnmountsAndReopensVerifiedG4()
        => VerifyAsync(second: false, initialStream: true, initialOverlay: true, initialSameMount: true, initialCloseOnly: true,
            resolvedStreams: true, normalHttpsWriterProgram: true, normalGui: UseNormalGuiMountAsync);

    private sealed class WriterFixtureApplication : Application { }

    private static async Task UseNormalGuiMountAsync(NormalGuiMountCase fixture)
    {
        Assert.True(V8LinuxPackagedReadOnlySession.HasQualifiedPackagedWriterBridge);
        using var uiDone = new CancellationTokenSource();
        using var login = CancellationTokenSource.CreateLinkedTokenSource(fixture.Stop);
        var appReady = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var ui = new Thread(() =>
        {
            try
            {
                AppBuilder.Configure<WriterFixtureApplication>().UsePlatformDetect().SetupWithoutStarting();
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
            var helper = Assert.IsType<DesktopV8LinuxMount>(DesktopV8LinuxMount.TryBind(fixture.Origin,
                fixture.Token, login.Token, normalWritable: true));
            Assert.True(helper.IsWritable);
            window = await Dispatcher.UIThread.InvokeAsync(() =>
            {
                var view = new V8OwnerVolumesWindow(new(fixture.Client, fixture.Identity, login.Token, helper));
                view.Show();
                view.FindControl<TextBox>("Deployment")!.Text = fixture.Identity.DeploymentId.ToString("D");
                view.FindControl<TextBox>("Fingerprint")!.Text = fixture.Pin.Fingerprint;
                Click(view, "Verify");
                return view;
            });
            await WaitAsync("owner volume list", () => window.FindControl<ListBox>("VolumeIds")!.ItemsSource?.Cast<object>()
                .Contains(fixture.VolumeId) == true);
            string local = Path.Combine(mount.FullName, fixture.RelativePath);
            for (int iteration = 0; iteration < 2; iteration++)
            {
                await Dispatcher.UIThread.InvokeAsync(() =>
                {
                    window.FindControl<ListBox>("VolumeIds")!.SelectedItem = fixture.VolumeId;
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
                    using var file = File.OpenHandle(local, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
                    RandomAccess.Write(file, fixture.Patch, fixture.Offset);
                    RandomAccess.FlushToDisk(file);
                }
                await using (var file = File.OpenRead(local))
                {
                    Assert.Equal(fixture.Size, file.Length);
                    byte[] sha = await SHA256.HashDataAsync(file, fixture.Stop);
                    Assert.Equal(fixture.ExpectedSha, sha);
                    Console.WriteLine($"V8_NORMAL_GUI_NATIVE_G4_SHA {Convert.ToHexString(sha)} ITERATION={iteration} BYTES={file.Length}");
                }
                if (iteration == 0)
                {
                    await Dispatcher.UIThread.InvokeAsync(() => Click(window, "UnmountLinux"));
                    await WaitAsync("explicit detach", () => window.FindControl<TextBlock>("Status")!.Text == "読み書きマウントを解除しました。"
                        && window.FindControl<Button>("MountLinux")!.IsEffectivelyEnabled);
                }
                else
                {
                    login.Cancel();
                    await WaitAsync("logout window close", () => !window.IsVisible);
                }
                while (await MountpointAsync(mount.FullName) != 32) await Task.Delay(25, fixture.Stop);
                Console.WriteLine($"V8_NORMAL_GUI_NATIVE_G4_DETACHED {iteration}");
            }
        }
        finally
        {
            try
            {
                login.Cancel();
                if (window is not null) await Dispatcher.UIThread.InvokeAsync(() => { if (window.IsVisible) window.Close(); });
                // Only remove this independently generated empty mount point,
                // never recursively walk the mounted drive.
                using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(15));
                while (await MountpointAsync(mount.FullName) != 32)
                    await Task.Delay(50, cleanup.Token);
                mount.Delete(recursive: false);
            }
            finally { uiDone.Cancel(); }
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
