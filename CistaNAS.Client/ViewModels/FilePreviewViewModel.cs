using System.Collections.ObjectModel;
using System.Text;
using CistaNAS.Client.Security;
using Avalonia.Media.Imaging;
using CistaNAS.Client.Services;
using CistaNAS.Shared.Media;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CistaNAS.Client.ViewModels;

public sealed partial class FilePreviewViewModel(IMountedFilePreviewService files) : ObservableObject, IDisposable
{
    private CancellationTokenSource? _read;
    private CancellationTokenSource? _listing;
    private long _listingVersion;
    private string _folder = "";
    private bool _disposed;
    private SecureBuffer? _pdf;
    private ImagePreviewDecoder.OwnedPreviewBitmap? _ownedImage;
    private IDisposable? _textReservation;
    private BufferedPreviewBudget Budget => files switch
    {
        MountedFilePreviewService mounted => mounted.Budget,
        RemoteFilePreviewService remote => remote.Budget,
        _ => DesktopPreviewSettings.Budget
    };
    [ObservableProperty] private ObservableCollection<PreviewEntry> _items = [];
    [ObservableProperty] private PreviewEntry? _selectedItem;
    [ObservableProperty] private string _location = "/";
    [ObservableProperty] private string _status = "写真・動画・PDF・テキストを選択してください。";
    [ObservableProperty] private string _text = "";
    [ObservableProperty] private Bitmap? _image;
    [ObservableProperty] private Stream? _video;
    [ObservableProperty] private string _pageLabel = "";
    private int _page, _pageCount;

    internal void ReportVideoError(string message) { if (!_disposed && Video is not null) Status = message; }

    public async Task RefreshAsync()
    {
        if (_disposed) return;
        long version = ++_listingVersion;
        string folder = _folder;
        _listing?.Cancel();
        _listing?.Dispose();
        _listing = new CancellationTokenSource();
        var ct = _listing.Token;
        ClearPreview();
        SelectedItem = null;
        Items.Clear();
        Status = "写真・動画・PDF・テキストを選択してください。";
        try
        {
            var entries = await files.ListAsync(folder, ct);
            if (_disposed || ct.IsCancellationRequested || version != _listingVersion) return;
            Items = new(entries);
            Location = "/" + folder;
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) { if (!_disposed && !ct.IsCancellationRequested && version == _listingVersion) Status = ex.Message; }
    }

    [RelayCommand] private async Task UpAsync()
    {
        _folder = Path.GetDirectoryName(_folder) ?? "";
        await RefreshAsync();
    }

    [RelayCommand] private async Task OpenAsync()
    {
        var item = SelectedItem;
        if (item is null || _disposed) return;
        if (item.IsFolder) { _folder = item.RelativePath; await RefreshAsync(); return; }
        ClearPreview();
        _read = new CancellationTokenSource();
        var ct = _read.Token;
        Status = "読み込み中...";
        try
        {
            if (files is RemoteFilePreviewService remote && RemoteFilePreviewService.IsVideo(item.Name))
            {
                var video = await remote.OpenStreamAsync(item.RelativePath, ct);
                if (_disposed || ct.IsCancellationRequested) { video.Dispose(); return; }
                Status = item.Name;
                Video = video;
                return;
            }
            if (files is RemoteFilePreviewService && RemoteFilePreviewService.IsPdf(item.Name))
            {
                using var pdf = await files.ReadAsync(item.RelativePath, ct);
                var first = await Task.Run(() => PdfPreviewDecoder.Render(pdf.Buffer, 0), ct);
                if (_disposed || ct.IsCancellationRequested) { first.Image.Dispose(); return; }
                _pdf = new SecureBuffer(pdf.Buffer.ToArray());
                ApplyPage(0, first);
                Status = item.Name;
                return;
            }
            using var bytes = await files.ReadAsync(item.RelativePath, ct);
            ImagePreviewDecoder.OwnedPreviewBitmap? image = null;
            bool firstFrameOnly = false;
            string text = "";
            await Task.Run(() =>
            {
                if (MountedFilePreviewService.IsImage(item.Name))
                {
                    image = ImagePreviewDecoder.DecodeOwned(bytes.Buffer, Budget, false, out firstFrameOnly);
                }
                else
                {
                    using var stream = new MemoryStream(bytes.Buffer, writable: false);
                    using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
                    text = reader.ReadToEnd();
                }
            }, ct);
            if (ct.IsCancellationRequested || _disposed) { image?.Dispose(); return; }
            _ownedImage = image;
            Image = image?.Bitmap;
            if (image is null) _textReservation = bytes.TakeReservation();
            Text = text;
            Status = firstFrameOnly ? $"{item.Name}（アニメーション非対応。最初のフレームを表示）" : item.Name;
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) { if (!ct.IsCancellationRequested && !_disposed) Status = ex.Message; }
    }

    [RelayCommand] private Task NextPageAsync() => ShowPageAsync(_page + 1);
    [RelayCommand] private Task PreviousPageAsync() => ShowPageAsync(_page - 1);

    private async Task ShowPageAsync(int page)
    {
        if (_pdf is null || _read is null || page < 0 || page >= _pageCount) return;
        var ct = _read.Token;
        // Closing the viewer can clear its original bytes while the PDF decoder is running.
        using var input = new SecureBuffer(_pdf.Buffer.ToArray());
        try
        {
            var rendered = await Task.Run(() => PdfPreviewDecoder.Render(input.Buffer, page), ct);
            if (_disposed || ct.IsCancellationRequested) { rendered.Image.Dispose(); return; }
            ApplyPage(page, rendered);
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) { if (!_disposed && !ct.IsCancellationRequested) Status = ex.Message; }
    }

    private void ApplyPage(int page, (Bitmap Image, int Count) rendered)
    {
        var previous = Image;
        Image = rendered.Image;
        previous?.Dispose();
        _page = page;
        _pageCount = rendered.Count;
        PageLabel = $"{page + 1} / {_pageCount}";
    }

    private void ClearPreview()
    {
        _read?.Cancel();
        _read?.Dispose();
        _read = null;
        var video = Video;
        Video = null;
        video?.Dispose();
        _pdf?.Dispose();
        _pdf = null;
        _page = _pageCount = 0;
        PageLabel = "";
        var image = Image;
        Image = null;
        if (_ownedImage is { } owned) owned.Dispose();
        else image?.Dispose();
        _ownedImage = null;
        Text = "";
        _textReservation?.Dispose();
        _textReservation = null;
    }
    public void Dispose()
    {
        _disposed = true;
        _listing?.Cancel();
        _listing?.Dispose();
        _listing = null;
        ClearPreview();
        (files as IDisposable)?.Dispose();
        Items.Clear();
    }
}
