using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Runtime.InteropServices;
using Avalonia;
using Avalonia.Automation.Peers;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Themes.Fluent;
using Avalonia.VisualTree;
using CistaNAS.Client.Api;
using CistaNAS.Client.Services;
using CistaNAS.Client.ViewModels;
using CistaNAS.Client.Views;
using LibVLCSharp.Shared;

namespace CistaNAS.Viewer.SmokeTests;

public sealed class NativeViewerSmokeApp : Application
{
    private const string ClipName = "smoke.mp4";
    private static byte[] _clip = [];
    private static bool _software;

    [STAThread]
    public static int Main(string[] args)
    {
        if (args is ["--windows-prepare-race", var clip]) return WindowsVideoPreparationSmokeApp.Run(clip);
        if (args is ["--v8-first-setup-native", var root, var program, var hook]) return NativeV8FirstSetupSmokeApp.Run(root, program, hook);
        if (args is ["--preview-settings"]) return PreviewSettingsSmokeApp.Run();
        if (args is ["--japanese-font"]) return JapaneseFontSmokeApp.Run();
        if (args is ["--delayed-seek-notice", ..]) return DelayedSeekNoticeSmokeApp.Run(args[1..]);
        _software = args is ["--software-video", _];
        if (!_software && args.Length != 1)
        {
            Console.Error.WriteLine("Usage: CistaNAS.Viewer.SmokeTests [--software-video] <synthetic-mp4>");
            return 2;
        }
        _clip = File.ReadAllBytes(args[^1]);
        DesktopVideoRuntime.PrepareWindowing();
        return AppBuilder.Configure<NativeViewerSmokeApp>()
            .UsePlatformDetect().StartWithClassicDesktopLifetime([]);
    }

    public override void Initialize() => Styles.Add(new FluentTheme());

    public override void OnFrameworkInitializationCompleted()
    {
        var desktop = (IClassicDesktopStyleApplicationLifetime)ApplicationLifetime!;
        desktop.ShutdownMode = ShutdownMode.OnExplicitShutdown;
        var handler = new PreviewBackend(_clip);
        var http = new HttpClient(handler) { BaseAddress = new Uri("https://fixture.invalid") };
        var model = new FilePreviewViewModel(new RemoteFilePreviewService(new CistaNasApiClient(http), "smoke", null));
        var window = new FilePreviewWindow { DataContext = model };
        var surface = window.FindControl<VideoPreview>("VideoSurface")!;
        // The hosted Mac cannot create VLC's OpenGL context. Only CI overrides the video
        // output; a manual run without this flag requires the normal, visible NSView output.
        SoftwareFrames? frames = _software ? new SoftwareFrames() : null;
        if (frames is not null) surface.ConfigureSmokePlayback = frames.Attach;
        string? error = null;
        surface.PlaybackError += message => error ??= message;
        desktop.MainWindow = window;
        window.Opened += async (_, _) =>
        {
            int status = 1;
            try
            {
                using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(35));
                var ct = deadline.Token;
                await WaitAsync(() => model.Items.Count == 1, "list the synthetic file", ct);
                window.GetVisualDescendants().OfType<ListBox>().Single().SelectedIndex = 0;
                Click(window, "開く");

                await WaitAsync(() => surface.ObservePlayback() is
                    { State: VLCState.Playing, HasNativeSurface: true, IsSeekable: true,
                      DecodedAudio: > 0 } playback && (frames?.Count ?? playback.DisplayedPictures) > 0,
                    "receive decoded video frames and audio", ct, () => error);
                var initial = surface.ObservePlayback()!.Value;
                if (handler.RangeRequests == 0 || model.Video is not { } stream)
                    throw new InvalidOperationException("The viewer did not stream the clip through HTTP ranges.");
                Console.WriteLine(frames is null
                    ? $"Native output displayed {initial.DisplayedPictures} frames; decoded {initial.DecodedAudio} audio blocks."
                    : $"Attached native view; software output received {frames.Count} frames; decoded {initial.DecodedAudio} audio blocks (no OpenGL display).");

                Click(window, "再生 / 一時停止");
                await WaitAsync(() => surface.ObservePlayback()?.State == VLCState.Paused, "pause via the preview button", ct, () => error);
                long before = surface.ObservePlayback()!.Value.Position;
                Click(window, "+10秒");
                Click(window, "再生 / 一時停止");
                await WaitAsync(() => surface.ObservePlayback() is { State: VLCState.Playing } playing
                    && playing.Position >= before + 8_000, "seek forward and resume via the preview buttons", ct, () => error);

                Console.WriteLine($"Paused at {before} ms; resumed at {surface.ObservePlayback()!.Value.Position} ms after seeking.");
                window.Close();
                await surface.NativePlaybackStopped.WaitAsync(ct);
                if (stream.CanRead || surface.Input is not null || surface.ObservePlayback() is not null || error is not null)
                    throw new InvalidOperationException($"Closing did not release the playback session: {error}");
                Console.WriteLine("Preview closed, range stream disposed, and native playback stopped.");
                status = 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine(ex);
            }
            finally
            {
                try
                {
                    if (window.IsVisible) window.Close();
                    await surface.NativePlaybackStopped.WaitAsync(TimeSpan.FromSeconds(5));
                    frames?.Dispose();
                }
                catch (Exception ex)
                {
                    // If stop failed or hung, don't free buffers still owned by the decoder.
                    Console.Error.WriteLine($"Playback shutdown failed: {ex}");
                    status = 1;
                }
                http.Dispose();
                desktop.Shutdown(status);
            }
        };
        base.OnFrameworkInitializationCompleted();
    }

    private static void Click(Window window, string text)
    {
        var button = window.GetVisualDescendants().OfType<Button>()
            .Single(b => b.Content is string label && label == text);
        if (!button.IsEffectivelyVisible || !button.IsEffectivelyEnabled)
            throw new InvalidOperationException($"Preview button is not usable: {text}");
        new ButtonAutomationPeer(button).Invoke();
    }

    private static async Task WaitAsync(Func<bool> ready, string operation, CancellationToken ct, Func<string?>? playbackError = null)
    {
        try
        {
            while (!ready())
            {
                if (playbackError?.Invoke() is { } error)
                    throw new InvalidOperationException($"Could not {operation}: {error}");
                await Task.Delay(40, ct);
            }
        }
        catch (OperationCanceledException ex)
        {
            throw new TimeoutException($"Timed out while trying to {operation}.", ex);
        }
    }

    private sealed class SoftwareFrames : IDisposable
    {
        private const int Side = 32, Pitch = Side * 4, FrameBytes = Pitch * Side, Slots = 8;
        private readonly nint _buffer = Marshal.AllocHGlobal(FrameBytes * Slots + 31);
        private MediaPlayer.LibVLCVideoLockCb? _lock;
        private MediaPlayer.LibVLCVideoDisplayCb? _display;
        private int _next = -1;
        private int _count;

        public int Count => Volatile.Read(ref _count);

        public void Attach(MediaPlayer player)
        {
            nint aligned = (nint)((_buffer.ToInt64() + 31) & ~31L);
            _lock = (_, planes) =>
            {
                nint frame = aligned + (Interlocked.Increment(ref _next) % Slots) * FrameBytes;
                Marshal.WriteIntPtr(planes, frame);
                return frame;
            };
            _display = (_, _) => Interlocked.Increment(ref _count);
            player.SetVideoFormat("RV32", Side, Side, Pitch);
            player.SetVideoCallbacks(_lock, null, _display);
        }

        public void Dispose()
        {
            GC.KeepAlive(_lock);
            GC.KeepAlive(_display);
            Marshal.FreeHGlobal(_buffer);
        }
    }

    private sealed class PreviewBackend(byte[] clip) : HttpMessageHandler
    {
        private int _rangeRequests;
        public int RangeRequests => Volatile.Read(ref _rangeRequests);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            string? path = request.RequestUri?.AbsolutePath;
            if (request.Method != HttpMethod.Get)
                throw new InvalidOperationException($"Unexpected preview request: {request.Method} {path}");
            if (path == "/api/v1/files/smoke/")
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = JsonContent.Create(new
                    {
                        files = new[] { new { name = ClipName, length = clip.Length, createdAt = DateTimeOffset.UnixEpoch, modifiedAt = DateTimeOffset.UnixEpoch } },
                    }),
                });

            var range = request.Headers.Range?.Ranges.SingleOrDefault();
            if (path != $"/api/v1/files/smoke/{ClipName}" || range?.From is not long from
                || range.To is not long to || from < 0 || to < from || to >= clip.Length)
                throw new InvalidOperationException($"Unexpected preview range: {path} {request.Headers.Range}");
            Interlocked.Increment(ref _rangeRequests);
            var content = new ByteArrayContent(clip, (int)from, (int)(to - from + 1));
            content.Headers.ContentRange = new ContentRangeHeaderValue(from, to, clip.Length);
            var response = new HttpResponseMessage(HttpStatusCode.PartialContent) { Content = content };
            response.Headers.ETag = new EntityTagHeaderValue("\"viewer-fixture\"");
            return Task.FromResult(response);
        }
    }
}
