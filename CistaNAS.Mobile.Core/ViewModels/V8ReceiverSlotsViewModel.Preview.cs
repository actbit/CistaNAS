using System.Security.Cryptography;
using System.Text;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Media;
using CistaNAS.Mobile.Core.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CistaNAS.Mobile.Core.ViewModels;

public sealed partial class V8ReceiverSlotsViewModel
{
    internal const int ReceivedPreviewLimit = 64 * 1024;
    private const int ReceivedImageLimit = 8 * 1024 * 1024;
    private CancellationTokenSource? _previewStop;
    private ReadOnlyFileContent? _receivedVideo;
    [ObservableProperty] private bool _hasReceivedImage;
    [ObservableProperty] private V8ReceivedFileCandidateRow? _selectedReceivedFile;
    [ObservableProperty] private bool _hasSelectedReceivedFile;
    [ObservableProperty] private string _receivedPreviewPassword = "";
    [ObservableProperty] private bool _hasReceivedPreview;
    [ObservableProperty] private string _receivedPreview = "";
    [ObservableProperty] private string _receivedPreviewStatus = "";

    partial void OnSelectedReceivedFileChanged(V8ReceivedFileCandidateRow? value)
    {
        HasSelectedReceivedFile = value is not null;
        ClearReceivedPreview();
    }

    private void ClearReceivedFileSelection()
    {
        SelectedReceivedFile = null;
        ClearReceivedPreview();
    }

    [RelayCommand]
    private void ClearReceivedPreview()
    {
        _previewStop?.Cancel();
        _previewStop = null;
        var video = _receivedVideo;
        _receivedVideo = null;
        video?.Dispose();
        ReceivedPreviewPassword = "";
        HasReceivedPreview = HasReceivedImage = false;
        ReceivedPreview = ReceivedPreviewStatus = "";
    }

    [RelayCommand]
    private Task OpenReceivedPreviewAsync(CancellationToken ct) => OpenPreviewCoreAsync(null, null, ct);

    [RelayCommand]
    private Task OpenReceivedVideoAsync(CancellationToken ct) => OpenPreviewCoreAsync(null, null, ct, video: true);

    // The view owns a decoded image only after show succeeds. The model never retains file bytes.
    public Task OpenReceivedImagePreviewAsync(Func<byte[], IDisposable> decode, Action<IDisposable> show,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(decode);
        ArgumentNullException.ThrowIfNull(show);
        return OpenPreviewCoreAsync(decode, show, ct);
    }

    private Task OpenPreviewCoreAsync(Func<byte[], IDisposable>? decode, Action<IDisposable>? show,
        CancellationToken ct, bool video = false) => RunSessionBusyAsync(async () =>
    {
        if (_scope is not { } scope || _discovery is not { } discovery || !IsBound
            || _certifiedSelection is not { } volume || _certifiedOwner is not { } owner
            || SelectedReceivedFile is not { } selected || !ReceivedFiles.Contains(selected))
            return;

        using var operation = BeginOperation(app, ct);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(operation.Cancellation, scope.Cancellation);
        byte[] password = ReceivedPreviewPassword.Length is > 0 and <= 256
            ? Encoding.UTF8.GetBytes(ReceivedPreviewPassword) : [];
        long revision = _receivedInputRevision;
        try
        {
            ClearReceivedPreview();
            _previewStop = stop;
            scope.EnsureCurrent();
            if (password.Length == 0) throw new InvalidDataException();
            var hint = new CistaNasV8SigningIdentityClient.V8ReceivedFileHint(selected.FileId, selected.Generation);
            var reader = await discovery.OpenCertifiedVolumeFileAsync(volume, owner, hint, password, stop.Token)
                ?? throw new InvalidDataException();
            if (video)
            {
                reader.EnableShortLivedPlaybackChunkCache();
                ReadOnlyFileContent? opened = new V8ReadOnlyFileContent(selected.FileId.ToString("D") + ".mp4", reader);
                try
                {
                    try { await V8SelfContainedMp4.VerifyAsync(opened.Length, opened.ReadAsync, stop.Token); }
                    catch (InvalidDataException ex)
                    {
                        Publish(() => ReceivedPreviewStatus = ex.Message);
                        return;
                    }
                    Task<bool>? launched = null;
                    Publish(() =>
                    {
                        // Retain a cancellation handle for this one selection; the launcher
                        // independently owns disposal at the end of the native Activity.
                        _receivedVideo = opened;
                        launched = app.Viewer.LaunchAsync(opened);
                    });
                    if (launched is null) return;
                    if (!await launched)
                    {
                        Publish(() => ReceivedPreviewStatus = "この端末では MP4 をアプリ内表示できません。");
                        return;
                    }
                    opened = null; // viewer accepted ownership, selection may still cancel it
                    Publish(() => ReceivedPreviewStatus = "所有者の署名を照合済み: " + selected.Label);
                }
                finally
                {
                    if (ReferenceEquals(_receivedVideo, opened)) _receivedVideo = null;
                    opened?.Dispose();
                }
                return;
            }

            using var ownedReader = reader;
            if (reader.Length > (decode is null ? ReceivedPreviewLimit : ReceivedImageLimit))
            {
                Publish(() => ReceivedPreviewStatus = decode is null ? "テキストプレビューの上限は 64 KiB です。" : "画像プレビューの上限は 8 MiB です。");
                return;
            }

            // The typed reader is already scoped to an exact generation and authenticates empty files too.
            using var content = new V8ReadOnlyFileContent(selected.FileId.ToString("D") + ".txt", reader);
            byte[] bytes = new byte[checked((int)content.Length)];
            try
            {
                for (int offset = 0; offset < bytes.Length;)
                    offset += await content.ReadAsync(offset, bytes.AsMemory(offset), stop.Token);
                if (decode is not null)
                {
                    IDisposable? bitmap;
                    try { bitmap = await Task.Run(() => decode(bytes), stop.Token); }
                    catch (Exception ex) when (ex is ArgumentException or InvalidDataException or InvalidOperationException or NotSupportedException)
                    {
                        Publish(() => ReceivedPreviewStatus = "画像を表示できません。PNG/JPEG と画像サイズを確認してください。");
                        return;
                    }
                    try
                    {
                        Publish(() =>
                        {
                            show!(bitmap!);
                            bitmap = null;
                            HasReceivedImage = true;
                            ReceivedPreviewStatus = "所有者の署名を照合済み: " + selected.Label;
                        });
                    }
                    finally { bitmap?.Dispose(); }
                }
                else
                {
                    string preview = DecodeReceivedPreview(bytes);
                    Publish(() =>
                    {
                        ReceivedPreview = preview;
                        HasReceivedPreview = true;
                        ReceivedPreviewStatus = "所有者の署名を照合済み: " + selected.Label;
                    });
                }
            }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) when (ex is InvalidDataException or ArgumentException or CryptographicException
            or HttpRequestException or IOException or InvalidOperationException)
        {
            Publish(() => ReceivedPreviewStatus = "開けませんでした。署名・世代・受け取り用パスワードを確認してください。");
        }
        finally
        {
            if (ReferenceEquals(_previewStop, stop)) _previewStop = null;
            CryptographicOperations.ZeroMemory(password);
        }

        void Publish(Action update) => operation.Commit(() =>
        {
            if (stop.IsCancellationRequested || !scope.IsCurrent
                || !ReferenceEquals(_previewStop, stop) || !ReferenceEquals(_discovery, discovery)
                || revision != _receivedInputRevision || !ReferenceEquals(SelectedReceivedFile, selected)) return;
            update();
        });
    });

    internal static string DecodeReceivedPreview(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length > ReceivedPreviewLimit) throw new InvalidDataException();
        if (bytes.StartsWith(new byte[] { 0xef, 0xbb, 0xbf })) bytes = bytes[3..];
        string text = new UTF8Encoding(false, true).GetString(bytes);
        if (text.Any(c => char.IsControl(c) && c is not ('\r' or '\n' or '\t'))) throw new InvalidDataException();
        return text;
    }
}
