using System.Security.Cryptography;
using System.Text;
using Avalonia;
using Avalonia.Automation.Peers;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Themes.Fluent;
using Avalonia.VisualTree;
using CistaNAS.Client.Security;
using CistaNAS.Client.Services;
using CistaNAS.Client.ViewModels;
using CistaNAS.Client.Views;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Tests;

/// <summary>Only the isolated fixture may hand an already verified reader to this Win32 smoke.</summary>
internal sealed class NativeV8RecipientViewerFixtureApp(V8PinnedFileReader reader, byte[] expected, Func<Window, Task>? exerciseDiscovery) : Application
{
    private const string FileName = "verified-recipient-fixture.txt";
    private Exception? _failure;

    public static Task RunAsync(V8PinnedFileReader reader, byte[] expected, Func<Window, Task>? exerciseDiscovery = null)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("This smoke requires the Win32 viewer.");
        var completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var sta = new Thread(() =>
        {
            try
            {
                var app = new NativeV8RecipientViewerFixtureApp(reader, expected, exerciseDiscovery);
                int result = AppBuilder.Configure(() => app).UsePlatformDetect().StartWithClassicDesktopLifetime([]);
                if (app._failure is { } error) throw new InvalidOperationException("Native V8 Viewer smoke failed.", error);
                if (result != 0) throw new InvalidOperationException($"Native V8 Viewer exited with {result}.");
                completion.TrySetResult();
            }
            catch (Exception error) { completion.TrySetException(error); }
        }) { IsBackground = true, Name = "Native V8 recipient Viewer fixture" };
        sta.SetApartmentState(ApartmentState.STA);
        sta.Start();
        return completion.Task.WaitAsync(TimeSpan.FromSeconds(150));
    }

    public override void Initialize() => Styles.Add(new FluentTheme());

    public override void OnFrameworkInitializationCompleted()
    {
        var desktop = (IClassicDesktopStyleApplicationLifetime)ApplicationLifetime!;
        desktop.ShutdownMode = ShutdownMode.OnExplicitShutdown;
        var entry = new OneVerifiedFixtureFile(RemoteFilePreviewService.OpenPinnedV8Preview(reader), expected);
        var model = new FilePreviewViewModel(entry);
        var window = new FilePreviewWindow { DataContext = model };
        desktop.MainWindow = window;
        window.Opened += async (_, _) =>
        {
            try
            {
                if (exerciseDiscovery is not null) await exerciseDiscovery(window);
                using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
                while (model.Items.Count != 1) await Task.Delay(25, deadline.Token);
                Assert.True(window.IsVisible);
                Assert.True(window.TryGetPlatformHandle()?.Handle is { } handle && handle != IntPtr.Zero);
                Assert.Equal(0, entry.OpenCount);
                Assert.Equal(FileName, Assert.Single(model.Items).Name);
                window.GetVisualDescendants().OfType<ListBox>().Single().SelectedIndex = 0;
                var button = window.GetVisualDescendants().OfType<Button>().Single(b => b.Content is "開く");
                Assert.True(button.IsEffectivelyVisible && button.IsEffectivelyEnabled);
                new ButtonAutomationPeer(button).Invoke();

                string expectedText = Encoding.UTF8.GetString(expected);
                // Inspect the actual read-only control, not just the VM field.
                while (!window.GetVisualDescendants().OfType<TextBox>()
                    .Any(x => x.IsEffectivelyVisible && x.IsReadOnly && x.Text == expectedText))
                    await Task.Delay(25, deadline.Token);
                Assert.Equal(1, entry.OpenCount);
                Assert.Equal(expectedText, model.Text);
                window.Close();
                Assert.Empty(model.Text);
                Assert.False(entry.IsReadable);
            }
            catch (Exception error) { _failure = error; }
            finally
            {
                if (window.IsVisible) window.Close();
                entry.Dispose();
                desktop.Shutdown(_failure is null ? 0 : 1);
            }
        };
        base.OnFrameworkInitializationCompleted();
    }

    private sealed class OneVerifiedFixtureFile(Stream content, byte[] expected) : IMountedFilePreviewService, IDisposable
    {
        public int OpenCount { get; private set; }
        public bool IsReadable => content.CanRead;

        public Task<PreviewEntry[]> ListAsync(string relative, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            Assert.Empty(relative);
            return Task.FromResult<PreviewEntry[]>([new(FileName, FileName, false)]);
        }

        public async Task<SecureBuffer> ReadAsync(string relative, CancellationToken ct)
        {
            Assert.Equal(FileName, relative);
            Assert.Equal(1, ++OpenCount);
            Assert.Equal(expected.Length, content.Length);
            var result = new SecureBuffer(new byte[expected.Length]);
            try
            {
                await content.ReadExactlyAsync(result.Buffer, ct);
                Assert.Equal(expected, result.Buffer);
                Assert.Equal(SHA256.HashData(expected), SHA256.HashData(result.Buffer));
                Assert.Equal(0, await content.ReadAsync(new byte[1], ct));
                return result;
            }
            catch { result.Dispose(); throw; }
        }

        public void Dispose() => content.Dispose();
    }
}
