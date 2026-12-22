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

    internal Task NativePlaybackStopped => _stopping;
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
        if (!_stopping.IsCompleted) return;
        if (_surface is not { Handle: not 0 } surface || Input is not Stream source || ReferenceEquals(source, _failedInput) || _player is not null) return;
        try
        {
            _vlc = DesktopVideoRuntime.Create();
            _player = new MediaPlayer(_vlc);
            if (OperatingSystem.IsMacOS()) _retainedMacView = DesktopVideoRuntime.RetainMacView(surface.Handle);
            DesktopVideoRuntime.AttachSurface(_player, surface);
            ConfigureSmokePlayback?.Invoke(_player);
            _player.EncounteredError += OnPlaybackError;
            _playingStream = source;
            _mediaInput = new StreamMediaInput(source);
            _media = new Media(_vlc, _mediaInput);
            if (VerifiedMp4Only)
            {
                _media.AddOption(":demux=mp4");
                _media.AddOption(":no-sub-autodetect-file");
            }
            if (!_player.Play(_media)) throw new InvalidOperationException("動画を再生できませんでした。");
        }
        catch (Exception ex)
        {
            _failedInput = source;
            StopPlayback();
            PlaybackError?.Invoke($"動画を再生できません: {ex.Message}");
        }
    }

    private void OnPlaybackError(object? sender, EventArgs e)
        => Dispatcher.UIThread.Post(() =>
        {
            if (ReferenceEquals(sender, _player)) PlaybackError?.Invoke("動画を再生できません。形式や接続を確認してください。");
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
        (_playingStream as CistaNAS.Client.Services.RemoteFilePreviewService.PreviewRangeStream)?.DiscardReadAhead();
        player.Time = Math.Clamp(player.Time + milliseconds, 0L, Math.Max(0L, player.Length));
    }

    private void StopPlayback()
    {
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
