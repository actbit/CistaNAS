using Avalonia;
using Avalonia.Controls;
using Avalonia.Platform;
using Avalonia.Threading;
using CistaNAS.Client.Services;
using LibVLCSharp.Shared;

namespace CistaNAS.Client.Views;

/// <summary>Native child view for in-app LibVLC playback from a seekable read-only stream.</summary>
public sealed class VideoPreview : NativeControlHost
{
    public static readonly StyledProperty<Stream?> InputProperty =
        AvaloniaProperty.Register<VideoPreview, Stream?>(nameof(Input));

    public Stream? Input { get => GetValue(InputProperty); set => SetValue(InputProperty, value); }
    internal event Action<string>? PlaybackError;
    internal event Action<string?>? SeekPendingChanged;
    private string? _seekNotice;
    internal bool IsSeekPending { get; private set; }
    private DispatcherTimer? _seekTimer;
    private long _seekTarget;
    private long _observedSeekTime = -1;
    private int _observedSeekPictures;
    internal bool VerifiedMp4Only { get; set; }
    private IPlatformHandle? _surface;
    private LibVLC? _vlc;
    private MediaPlayer? _player;
    private Media? _media;
    private StreamMediaInput? _mediaInput;
    private Stream? _playingStream;
    private Stream? _failedInput;
    private nint _retainedMacView;
    private Task _stopping = Task.CompletedTask;
    private Task _starting = Task.CompletedTask;
    private long _startVersion;

    // Read-only diagnostics used by the stand-alone native UI smoke test.
    internal (VLCState State, long Position, bool HasNativeSurface, bool IsSeekable,
        int DisplayedPictures, int DecodedAudio)? ObservePlayback()
    {
        if (_player is not { } player || _media is not { } media) return null;
        bool attached = _surface is { Handle: not 0 } surface && (OperatingSystem.IsMacOS()
            ? player.NsObject == surface.Handle : OperatingSystem.IsLinux()
            ? player.XWindow == unchecked((uint)surface.Handle) : player.Hwnd == surface.Handle);
        var stats = media.Statistics;
        return (player.State, player.Time, attached, player.IsSeekable, stats.DisplayedPictures, stats.DecodedAudio);
    }

    internal Task NativePlaybackStopped => Task.WhenAll(_stopping, _starting);
    internal bool IsPreparingPlayback => !_starting.IsCompleted;
    internal bool HasAvailableNativeSurface => _surface is { Handle: not 0 };
    internal Action<MediaPlayer>? ConfigureSmokePlayback { get; set; }

    protected override IPlatformHandle CreateNativeControlCore(IPlatformHandle parent)
    {
        var handle = base.CreateNativeControlCore(parent);
        _surface = handle;
        Dispatcher.UIThread.Post(StartPlayback);
        return handle;
    }

    protected override void DestroyNativeControlCore(IPlatformHandle control)
    {
        _surface = null;
        StopPlayback();
        base.DestroyNativeControlCore(control);
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property != InputProperty) return;
        _failedInput = null;
        StopPlayback();
        StartPlayback();
    }

    private void StartPlayback()
    {
        if (_surface is not { Handle: not 0 } surface || Input is not Stream source || ReferenceEquals(source, _failedInput) || _player is not null) return;
        if (!_stopping.IsCompleted || !_starting.IsCompleted)
        {
            if (OperatingSystem.IsWindows()) _playingStream = source; // Pending input is owned even before native preparation.
            return;
        }
        // Windows plugin loading and decoder construction can block the UI thread.
        // Prepare only unattached native objects on the worker; HWND binding, stream
        // ownership and publishing the player remain on the UI thread.
        if (OperatingSystem.IsWindows())
        {
            _playingStream = source;
            long version = _startVersion;
            _starting = PrepareWindowsPlaybackAsync(surface, source, version);
            _ = _starting.ContinueWith(_ => Dispatcher.UIThread.Post(StartPlayback), TaskScheduler.Default);
            return;
        }
        try
        {
            _vlc = DesktopVideoRuntime.Create();
            _player = new MediaPlayer(_vlc);
            StartPreparedPlayback(surface, source);
        }
        catch (Exception ex)
        {
            _failedInput = source;
            StopPlayback();
            PlaybackError?.Invoke($"動画を再生できません: {ex.Message}");
        }
    }

    private async Task PrepareWindowsPlaybackAsync(IPlatformHandle surface, Stream source, long version)
    {
        LibVLC? vlc = null;
        MediaPlayer? player = null;
        // The verified V8 preview uses a seekable decrypted stream. Windows
        // hardware decoder reinitialization can stall after a seek; use the
        // LibVLC 3 software decoder for this narrowly scoped playback path.
        // Keep the native HWND output and the existing motion verification.
        bool useSoftwareDecoder = VerifiedMp4Only;
        try
        {
            (vlc, player) = await Task.Run(() =>
            {
                var runtime = useSoftwareDecoder
                    ? DesktopVideoRuntime.Create("--avcodec-hw=none")
                    : DesktopVideoRuntime.Create();
                try { return (runtime, new MediaPlayer(runtime)); }
                catch { runtime.Dispose(); throw; }
            }).ConfigureAwait(false);
            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                // The window may have closed, changed native child, or selected
                // another input (including A -> B -> A) during plugin loading.
                if (!IsCurrentPreparation(surface, source, version)) return;
                _vlc = vlc;
                _player = player;
                vlc = null;
                player = null;
                try { StartPreparedPlayback(surface, source); }
                catch (Exception ex) { FailCurrentPlayback(source, ex); }
            });
        }
        catch (Exception ex)
        {
            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                if (IsCurrentPreparation(surface, source, version)) FailCurrentPlayback(source, ex);
            });
        }
        finally
        {
            // A stale preparation was never attached to an HWND or media stream.
            // Dispose it on the worker before permitting a newer preparation.
            if (player is not null || vlc is not null)
                await Task.Run(() => { try { player?.Dispose(); } finally { vlc?.Dispose(); } }).ConfigureAwait(false);
        }
    }

    private bool IsCurrentPreparation(IPlatformHandle surface, Stream source, long version) =>
        version == _startVersion && ReferenceEquals(_surface, surface) && ReferenceEquals(Input, source)
        && ReferenceEquals(_playingStream, source) && _player is null && _stopping.IsCompleted;

    private void FailCurrentPlayback(Stream source, Exception ex)
    {
        _failedInput = source;
        StopPlayback();
        PlaybackError?.Invoke($"動画を再生できません: {ex.Message}");
    }

    private void StartPreparedPlayback(IPlatformHandle surface, Stream source)
    {
        var player = _player ?? throw new InvalidOperationException("Missing prepared player.");
        var vlc = _vlc ?? throw new InvalidOperationException("Missing prepared runtime.");
        if (OperatingSystem.IsMacOS()) _retainedMacView = DesktopVideoRuntime.RetainMacView(surface.Handle);
        DesktopVideoRuntime.AttachSurface(player, surface);
        ConfigureSmokePlayback?.Invoke(player);
        player.EncounteredError += OnPlaybackError;
        _playingStream = source;
        _mediaInput = new StreamMediaInput(source);
        _media = new Media(vlc, _mediaInput);
        if (VerifiedMp4Only)
        {
            _media.AddOption(":demux=mp4");
            _media.AddOption(":no-sub-autodetect-file");
        }
        if (!player.Play(_media)) throw new InvalidOperationException("動画を再生できませんでした。");
    }

    private void OnPlaybackError(object? sender, EventArgs e)
        => Dispatcher.UIThread.Post(() =>
        {
            if (ReferenceEquals(sender, _player))
            {
                SetSeekPending(false);
                PlaybackError?.Invoke("動画を再生できません。形式や接続を確認してください。");
            }
        });

    internal void Toggle()
    {
        if (_player is null) return;
        if (_player.State == VLCState.Ended && _media is not null) _player.Play(_media);
        else _player.Pause();
    }

    internal void Seek(long milliseconds)
    {
        if (_player is not { IsSeekable: true } player) return;
        long current = player.Time;
        long target = Math.Clamp(current + milliseconds, 0L, Math.Max(0L, player.Length));
        (_playingStream as CistaNAS.Client.Services.RemoteFilePreviewService.PreviewRangeStream)?.DiscardReadAhead();
        if (target != current)
        {
            _seekTarget = target;
            _observedSeekTime = -1;
            SetSeekPending(true);
        }
        player.Time = target;
    }

    // The native clock can jump immediately on a seek while the actual picture is
    // frozen. This label means only that playback motion has not been observed;
    // LibVLC 3 does not expose a decoded-frame PTS for exact seek completion.
    private void SetSeekPending(bool pending)
    {
        if (IsSeekPending == pending) return;
        IsSeekPending = pending;
        if (pending)
        {
            if (_seekTimer is null)
            {
                _seekTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(100) };
                _seekTimer.Tick += (_, _) => ObserveSeekMotion();
            }
            _seekTimer.Start();
        }
        else _seekTimer?.Stop();
        UpdateSeekNotice(pending && _player?.State == VLCState.Paused);
    }

    private void UpdateSeekNotice(bool paused)
    {
        string? notice = !IsSeekPending ? null : paused
            ? "シーク後の再生待ち（一時停止中）" : "シーク後の再生待ち…";
        if (notice == _seekNotice) return;
        _seekNotice = notice;
        SeekPendingChanged?.Invoke(notice);
    }

    private void ObserveSeekMotion()
    {
        if (!IsSeekPending) return;
        if (_player is not { } player || _media is not { } media ||
            player.State is VLCState.Error or VLCState.Ended or VLCState.Stopped)
        {
            SetSeekPending(false);
            return;
        }
        UpdateSeekNotice(player.State == VLCState.Paused);
        if (player.State != VLCState.Playing)
        {
            _observedSeekTime = -1; // A paused clock is not playback progress.
            return;
        }
        long time = player.Time;
        int pictures = media.Statistics.DisplayedPictures;
        if (_observedSeekTime < 0)
        {
            if (Math.Abs(time - _seekTarget) <= 1500)
            {
                _observedSeekTime = time;
                _observedSeekPictures = pictures;
            }
            return;
        }
        if (time < _observedSeekTime || Math.Abs(time - _seekTarget) > 3000)
        {
            _observedSeekTime = -1;
            return;
        }
        if (time >= _observedSeekTime + 100 && pictures > _observedSeekPictures)
            SetSeekPending(false);
    }

    private void StopPlayback()
    {
        _startVersion++; // Invalidate any pending unattached Windows preparation.
        SetSeekPending(false);
        _playingStream?.Dispose(); // Cancel network/decrypt reads before native stop.
        _playingStream = null;
        var player = _player;
        var media = _media;
        var mediaInput = _mediaInput;
        var vlc = _vlc;
        var macView = _retainedMacView;
        _retainedMacView = 0;
        _player = null;
        _media = null;
        _mediaInput = null;
        _vlc = null;
        if (player is not null) player.EncounteredError -= OnPlaybackError;

        void Release()
        {
            try { player?.Stop(); }
            finally
            {
                player?.Dispose();
                media?.Dispose();
                mediaInput?.Dispose();
                vlc?.Dispose();
            }
        }

        if (OperatingSystem.IsMacOS() && player is not null)
        {
            _stopping = Task.Run(Release);
            _ = _stopping.ContinueWith(task => Dispatcher.UIThread.Post(() =>
            {
                if (macView != 0) DesktopVideoRuntime.ReleaseMacView(macView);
                if (task.Exception is not null)
                    PlaybackError?.Invoke("前の動画の停止に失敗しました。");
                StartPlayback();
            }), TaskScheduler.Default);
        }
        else
        {
            try { Release(); }
            finally { if (macView != 0) DesktopVideoRuntime.ReleaseMacView(macView); }
        }
    }
}
