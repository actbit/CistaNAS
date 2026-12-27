using System.Diagnostics;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Themes.Fluent;
using Avalonia.Threading;
using CistaNAS.Client.Services;
using CistaNAS.Client.Views;
using LibVLCSharp.Shared;

namespace CistaNAS.Viewer.SmokeTests;

// Exercise the actual HWND/LibVLC path with an immediate A -> B -> A selection
// before the first native preparation can publish. No simulated decoder or data.
internal sealed class WindowsVideoPreparationSmokeApp : Application
{
    private static byte[] _clip = [];

    public static int Run(string clip)
    {
        if (!OperatingSystem.IsWindows()) return 2;
        _clip = File.ReadAllBytes(clip);
        DesktopVideoRuntime.PrepareWindowing();
        return AppBuilder.Configure<WindowsVideoPreparationSmokeApp>()
            .UsePlatformDetect().StartWithClassicDesktopLifetime([]);
    }

    public override void Initialize() => Styles.Add(new FluentTheme());

    public override void OnFrameworkInitializationCompleted()
    {
        var desktop = (IClassicDesktopStyleApplicationLifetime)ApplicationLifetime!;
        desktop.ShutdownMode = ShutdownMode.OnExplicitShutdown;
        var video = new VideoPreview();
        var window = new Window { Title = "CistaNAS Viewer preparation QA", Width = 640, Height = 400, Content = video };
        desktop.MainWindow = window;
        int attached = 0;
        string? error = null;
        video.ConfigureSmokePlayback = player => { attached++; player.Mute = true; };
        video.PlaybackError += message => error ??= message;
        window.Opened += async (_, _) =>
        {
            int status = 1;
            Window? pendingWindow = null;
            VideoPreview? pendingVideo = null;
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(35));
            var ct = deadline.Token;
            var clock = Stopwatch.StartNew();
            long last = 0, maximum = 0;
            var heartbeat = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(50) };
            heartbeat.Tick += (_, _) => { long now = clock.ElapsedMilliseconds; maximum = Math.Max(maximum, now - last); last = now; };
            heartbeat.Start();
            async Task Wait(Func<bool> predicate)
            {
                while (!predicate())
                {
                    if (error is not null) throw new InvalidOperationException(error);
                    await Task.Delay(25, ct);
                }
            }
            try
            {
                await Wait(() => video.HasAvailableNativeSurface);
                using var a = new TrackedStream(_clip);
                using var b = new TrackedStream(_clip);
                using var finalA = new TrackedStream(_clip);
                long start = clock.ElapsedMilliseconds;
                video.Input = a;
                if (!video.IsPreparingPlayback || video.ObservePlayback() is not null)
                    throw new InvalidOperationException("Windows preparation published synchronously.");
                video.Input = b;
                video.Input = finalA;
                long selectionMs = clock.ElapsedMilliseconds - start;
                if (!a.Disposed || !b.Disposed || a.Reads != 0 || b.Reads != 0 || attached != 0)
                    throw new InvalidOperationException("Superseded input was not revoked before native attachment.");
                await Wait(() => video.ObservePlayback() is { HasNativeSurface: true, DisplayedPictures: > 0, IsSeekable: true, Position: > 0 });
                if (attached != 1 || a.Reads != 0 || b.Reads != 0 || finalA.Reads == 0)
                    throw new InvalidOperationException("A stale preparation attached or read media.");
                video.Input = null;
                await video.NativePlaybackStopped.WaitAsync(ct);
                if (!finalA.Disposed || video.ObservePlayback() is not null)
                    throw new InvalidOperationException("Final player did not close.");
                window.Close();
                Console.WriteLine($"WINDOWS_VIDEO_PREPARE_SWITCH_PASS SELECTION_MS={selectionMs} HEARTBEAT_MAX_MS={maximum} ATTACHES={attached}");

                pendingVideo = new VideoPreview();
                int pendingAttached = 0;
                pendingVideo.ConfigureSmokePlayback = player => { pendingAttached++; player.Mute = true; };
                pendingVideo.PlaybackError += message => error ??= message;
                pendingWindow = new Window { Title = "CistaNAS Viewer close-during-preparation QA", Width = 640, Height = 400, Content = pendingVideo };
                pendingWindow.Show();
                await Wait(() => pendingVideo.HasAvailableNativeSurface);
                using var pendingStream = new TrackedStream(_clip);
                pendingVideo.Input = pendingStream;
                if (!pendingVideo.IsPreparingPlayback) throw new InvalidOperationException("No pending preparation to cancel.");
                pendingWindow.Close();
                await pendingVideo.NativePlaybackStopped.WaitAsync(ct);
                await Wait(() => !pendingVideo.HasAvailableNativeSurface);
                if (pendingAttached != 0 || pendingStream.Reads != 0 || !pendingStream.Disposed || pendingVideo.ObservePlayback() is not null || error is not null)
                    throw new InvalidOperationException("Close during preparation published stale work.");
                Console.WriteLine("WINDOWS_VIDEO_PREPARE_CLOSE_PASS NO_ATTACH NO_READ DISPOSED");
                status = 0;
            }
            catch (Exception ex) { Console.Error.WriteLine(ex); }
            finally
            {
                heartbeat.Stop();
                if (pendingWindow?.IsVisible == true) pendingWindow.Close();
                if (window.IsVisible) window.Close();
                try
                {
                    await Task.WhenAll(video.NativePlaybackStopped, pendingVideo?.NativePlaybackStopped ?? Task.CompletedTask)
                        .WaitAsync(TimeSpan.FromSeconds(5));
                }
                catch (Exception ex) { Console.Error.WriteLine(ex); status = 1; }
                desktop.Shutdown(status);
            }
        };
        base.OnFrameworkInitializationCompleted();
    }

    private sealed class TrackedStream(byte[] clip) : MemoryStream(clip, writable: false)
    {
        private int _reads;
        public int Reads => Volatile.Read(ref _reads);
        public bool Disposed { get; private set; }
        public override int Read(byte[] buffer, int offset, int count) { Interlocked.Increment(ref _reads); return base.Read(buffer, offset, count); }
        public override int Read(Span<byte> buffer) { Interlocked.Increment(ref _reads); return base.Read(buffer); }
        protected override void Dispose(bool disposing) { if (disposing) Disposed = true; base.Dispose(disposing); }
    }
}
