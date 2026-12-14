using Avalonia;
using Avalonia.Controls;
using Avalonia.Platform;
using Avalonia.Threading;
using LibVLCSharp.Shared;

namespace CistaNAS.Client.Views;

/// <summary>Windows child window for in-app LibVLC playback from a seekable read-only stream.</summary>
public sealed class WindowsVideoPreview : NativeControlHost
{
    public static readonly StyledProperty<Stream?> InputProperty =
        AvaloniaProperty.Register<WindowsVideoPreview, Stream?>(nameof(Input));

    public Stream? Input { get => GetValue(InputProperty); set => SetValue(InputProperty, value); }
    internal event Action<string>? PlaybackError;
    private nint _window;
    private LibVLC? _vlc;
    private MediaPlayer? _player;
    private Media? _media;
    private StreamMediaInput? _mediaInput;
    private Stream? _playingStream;

    protected override IPlatformHandle CreateNativeControlCore(IPlatformHandle parent)
    {
        var handle = base.CreateNativeControlCore(parent);
        _window = handle.Handle;
        Dispatcher.UIThread.Post(StartPlayback);
        return handle;
    }

    protected override void DestroyNativeControlCore(IPlatformHandle control)
    {
        _window = 0;
        StopPlayback();
        base.DestroyNativeControlCore(control);
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property != InputProperty) return;
        StopPlayback();
        StartPlayback();
    }

    private void StartPlayback()
    {
        if (_window == 0 || Input is not Stream source || _player is not null) return;
        try
        {
            Core.Initialize();
            _vlc = new LibVLC("--no-video-title-show", "--no-spu", "--no-plugins-cache",
                "--input-repeat=0", "--no-metadata-network-access");
            _player = new MediaPlayer(_vlc) { Hwnd = _window };
            _player.EncounteredError += OnPlaybackError;
            _playingStream = source;
            _mediaInput = new StreamMediaInput(source);
            _media = new Media(_vlc, _mediaInput);
            if (!_player.Play(_media)) throw new InvalidOperationException("動画を再生できませんでした。");
        }
        catch (Exception ex)
        {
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
        player.Time = Math.Clamp(player.Time + milliseconds, 0L, Math.Max(0L, player.Length));
    }

    private void StopPlayback()
    {
        // Cancel network/decrypt reads before the synchronous native stop.
        _playingStream?.Dispose();
        _playingStream = null;
        if (_player is not null)
        {
            _player.EncounteredError -= OnPlaybackError;
            _player.Stop();
            _player.Dispose();
            _player = null;
        }
        _media?.Dispose();
        _media = null;
        _mediaInput?.Dispose();
        _mediaInput = null;
        _vlc?.Dispose();
        _vlc = null;
    }
}
