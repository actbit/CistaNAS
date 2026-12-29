using System.Security.Cryptography;
using System.Text;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Media.Imaging;
using CistaNAS.Client.Services;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Shared.Media;
using static CistaNAS.Client.Api.CistaNasV8SigningIdentityClient;

namespace CistaNAS.Client.Views;

public partial class V8ReceivedSharesWindow
{
    private const int PdfPreviewLimit = 8 * 1024 * 1024;
    private IDisposable? _textReservation;
    private ImagePreviewDecoder.OwnedPreviewBitmap? _ownedPreviewBitmap;
    private Bitmap? _previewBitmap;
    private sealed record PdfPages(FileRow Row, byte[] Bytes, int Count)
    {
        public int Page { get; set; }
    }
    private PdfPages? _pdfPages;
    // UI-thread ownership; a worker may borrow bytes only until the awaited render finishes.
    private PdfPages? _pdfRenderBorrow;
    private Stream? _previewVideo;
    private V8CertifiedRecipientVolume? _certifiedVolume;
    private V8VerifiedSlotOwner? _certifiedOwner;
    private int? _nextFileOffset;
    private long _fileRevision;
    private long _minimumNamespaceRevision;
    private CancellationTokenSource? _previewOperation;

    private void InvalidateCertifiedFiles()
    {
        ++_fileRevision;
        ClearRevoke();
        PrepareRevoke.IsVisible = false;
        _certifiedVolume = null;
        _minimumNamespaceRevision = 0;
        NamespacePassword.Text = "";
        _certifiedOwner = null;
        _nextFileOffset = null;
        VerifiedSummary.Text = "";
        FilePanel.IsVisible = false;
        NextFilePage.IsEnabled = false;
        FileRows.ItemsSource = null;
        NamedVaultPanel.IsVisible = false;
        ClearPreview();
    }

    private void ClearPreview()
    {
        _previewOperation?.Cancel();
        _previewOperation = null;
        PreviewPassword.Text = NamedVaultPassphrase.Text = PreviewText.Text = PreviewStatus.Text = "";
        _textReservation?.Dispose();
        _textReservation = null;
        // Hide the content itself as well as its scroll host. A content presenter can
        // detach the TextBlock from the visual tree when the scroll host is hidden.
        var video = _previewVideo;
        _previewVideo = null;
        video?.Dispose(); // Cancels range reads before the native renderer is released.
        PreviewVideo.Input = null;
        VideoPanel.IsVisible = false;
        var pages = _pdfPages;
        _pdfPages = null;
        if (pages is not null && !ReferenceEquals(_pdfRenderBorrow, pages))
            CryptographicOperations.ZeroMemory(pages.Bytes);
        PdfPagePanel.IsVisible = false;
        PdfPageLabel.Text = "";
        ClearRaster();
        PreviewText.IsVisible = PreviewImage.IsVisible = PreviewScroll.IsVisible = false;
        DismissPreview.IsEnabled = false;
    }

    private void ClearRaster()
    {
        PreviewImage.Source = null;
        PreviewImage.IsVisible = false;
        if (_ownedPreviewBitmap is { } owned) owned.Dispose();
        else _previewBitmap?.Dispose();
        _ownedPreviewBitmap = null;
        _previewBitmap = null;
    }

    private void UpdatePdfPageControls(PdfPages pages)
    {
        PdfPagePanel.IsVisible = true;
        PdfPageLabel.Text = $"{pages.Page + 1} / {pages.Count}";
        PreviousPdfPage.IsEnabled = pages.Page > 0;
        NextPdfPage.IsEnabled = pages.Page < pages.Count - 1;
    }

    private async void PreviousPdfPageClick(object? sender, RoutedEventArgs e) => await NavigatePdfAsync(-1);
    private async void NextPdfPageClick(object? sender, RoutedEventArgs e) => await NavigatePdfAsync(1);

    private Task NavigatePdfAsync(int direction) => RunAsync(async () =>
    {
        if (_session is not { } session || _model is not { } model || _certifiedVolume is not { } volume
            || _certifiedOwner is not { } owner || _pdfPages is not { } pages
            || pages.Row.VerifiedName is not { } entry || !ReferenceEquals(FileRows.SelectedItem, pages.Row)) return;
        int index = pages.Page + direction;
        if (index < 0 || index >= pages.Count) return;

        using var stop = CancellationTokenSource.CreateLinkedTokenSource(_stop, session.Lifetime);
        long revision = _fileRevision;
        try
        {
            _previewOperation = stop;
            // Keep only the selected document's already verified bytes. Recheck live
            // recipient authority and its exact signed descriptor before another render.
            bool current = await model.RevalidateOpenedNamedVolumeFileAsync(volume, owner, entry, stop.Token);
            if (!CanShow()) return;
            if (!current) throw new InvalidDataException();

            // Clear the old raster before starting another native render. The only
            // PDF source buffer is borrowed until that render returns, including on close.
            ClearRaster();
            _pdfRenderBorrow = pages;
            var result = await Task.Run(() => PdfPreviewDecoder.Render(pages.Bytes, index), stop.Token);
            if (!CanShow()) { result.Image.Dispose(); return; }
            if (result.Count != pages.Count) { result.Image.Dispose(); throw new InvalidDataException(); }

            _previewBitmap = result.Image;
            PreviewImage.Source = result.Image;
            PreviewImage.IsVisible = true;
            pages.Page = index;
            UpdatePdfPageControls(pages);
            PreviewStatus.Text = "所有者の署名を照合済み: " + pages.Row;
        }
        catch (OperationCanceledException) { if (CanShow()) ClearPreview(); }
        catch (Exception ex) when (ex is InvalidDataException or ArgumentException or CryptographicException
            or HttpRequestException or IOException or InvalidOperationException or NotSupportedException)
        {
            if (CanShow())
            {
                ClearPreview();
                PreviewStatus.Text = "PDFのページを開けませんでした。署名・世代・受け取り用パスワードを確認してください。";
            }
        }
        finally
        {
            if (ReferenceEquals(_previewOperation, stop)) _previewOperation = null;
            if (ReferenceEquals(_pdfRenderBorrow, pages))
            {
                _pdfRenderBorrow = null;
                if (!ReferenceEquals(_pdfPages, pages)) CryptographicOperations.ZeroMemory(pages.Bytes);
            }
        }

        bool CanShow() => Current && revision == _fileRevision && !stop.IsCancellationRequested
            && ReferenceEquals(_previewOperation, stop) && ReferenceEquals(_model, model)
            && ReferenceEquals(_pdfPages, pages) && ReferenceEquals(FileRows.SelectedItem, pages.Row);
    });

    private void FileSelectionChanged(object? sender, SelectionChangedEventArgs e)
    {
        ClearPreview();
        NamespacePassword.Text = "";
        NamedVaultPanel.IsVisible = FileRows.SelectedItem is FileRow { VerifiedName: not null };
        PreviewPassword.IsEnabled = OpenPreview.IsEnabled = FileRows.SelectedItem is FileRow;
        OpenImage.IsEnabled = FileRows.SelectedItem is FileRow;
        OpenPdf.IsEnabled = IsNamedPdf(FileRows.SelectedItem);
        OpenVideo.IsEnabled = FileRows.SelectedItem is FileRow { VerifiedName: null };
    }

    private void DismissPreviewClick(object? sender, RoutedEventArgs e) => ClearPreview();

    private async void VerifiedNamesClick(object? sender, RoutedEventArgs e) => await RunAsync(async () =>
    {
        if (_model is not { } model || _certifiedVolume is not { } volume || _certifiedOwner is not { } owner) return;
        long revision = _fileRevision;
        byte[] pass = NamespacePassword.Text is { Length: > 0 and <= 256 } input ? Encoding.UTF8.GetBytes(input) : [];
        NamespacePassword.Text = "";
        ClearPreview();
        FileRows.ItemsSource = null;
        _nextFileOffset = null;
        NextFilePage.IsEnabled = false;
        try
        {
            if (pass.Length == 0) throw new InvalidDataException();
            var names = await model.ListCertifiedVolumeNamesAsync(volume, owner, pass, _minimumNamespaceRevision, _stop);
            if (!Current || revision != _fileRevision || !ReferenceEquals(_model, model)) return;
            if (names is null)
            {
                PreviewStatus.Text = "署名済みのファイル名を取得できません。";
                return;
            }
            _minimumNamespaceRevision = names.CatalogRevision;
            var rows = names.Entries.Where(x => x.FileScope is not null).Select(x =>
                new FileRow(new(x.FileScope!.File.FileId, x.FileScope.ContentGeneration), x, names.CatalogRevision)).ToArray();
            FileRows.ItemsSource = rows;
            PreviewStatus.Text = rows.Length == 0 ? "共有ファイルはありません。" : "所有者の署名を確認したファイル名です。";
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) when (ex is InvalidDataException or ArgumentException or CryptographicException
            or HttpRequestException or IOException or InvalidOperationException)
        {
            if (Current && revision == _fileRevision && ReferenceEquals(_model, model))
                PreviewStatus.Text = "名前を表示できません。署名・世代・受け取り用パスワードを確認してください。";
        }
        finally { CryptographicOperations.ZeroMemory(pass); }
    });

    private async void FilesClick(object? sender, RoutedEventArgs e) => await RunAsync(() => LoadFilesAsync(0));

    private async void NextFileClick(object? sender, RoutedEventArgs e) =>
        await RunAsync(() => _nextFileOffset is int offset ? LoadFilesAsync(offset) : Task.CompletedTask);

    private async Task LoadFilesAsync(int offset)
    {
        if (_model is not { } model || _certifiedVolume is not { } chosen || _certifiedOwner is not { } owner) return;
        long revision = _fileRevision;
        ClearPreview();
        NamespacePassword.Text = "";
        FileRows.ItemsSource = null;
        _nextFileOffset = null;
        NextFilePage.IsEnabled = false;
        var page = await model.ListCertifiedVolumeFilesAsync(chosen, owner, offset, _stop);
        if (!Current || revision != _fileRevision || !ReferenceEquals(_model, model)) return;
        if (page is null)
        {
            PreviewStatus.Text = "ファイル候補を取得できません。受信候補を更新してください。";
            return;
        }
        FileRows.ItemsSource = page.Items.Select(hint => new FileRow(hint)).ToArray();
        _nextFileOffset = page.NextOffset;
        NextFilePage.IsEnabled = _nextFileOffset.HasValue;
        PreviewStatus.Text = page.Items.Length == 0 ? "ファイル候補はありません。" : "ファイル候補は未照合です。";
    }

    private enum PreviewKind { Text, Image, Pdf, Video }

    private static bool IsNamedPdf(object? selected) => selected is FileRow { VerifiedName: { } entry }
        && RemoteFilePreviewService.IsPdf(entry.RelativePath);

    private async void OpenPreviewClick(object? sender, RoutedEventArgs e) => await OpenPreviewAsync(PreviewKind.Text);
    private async void OpenNamedTextWithVaultClick(object? sender, RoutedEventArgs e) =>
        await OpenPreviewAsync(PreviewKind.Text, useNamedVault: true);
    private async void OpenImageClick(object? sender, RoutedEventArgs e) => await OpenPreviewAsync(PreviewKind.Image);
    private async void OpenPdfClick(object? sender, RoutedEventArgs e) => await OpenPreviewAsync(PreviewKind.Pdf);

    private async void OpenVideoClick(object? sender, RoutedEventArgs e) => await OpenPreviewAsync(PreviewKind.Video);
    private void ToggleVideoClick(object? sender, RoutedEventArgs e) => PreviewVideo.Toggle();
    private void VideoBackClick(object? sender, RoutedEventArgs e) => PreviewVideo.Seek(-10_000);
    private void VideoForwardClick(object? sender, RoutedEventArgs e) => PreviewVideo.Seek(10_000);

    private Task OpenPreviewAsync(PreviewKind kind, bool useNamedVault = false) => RunAsync(async () =>
    {
        if (_session is not { } session || _model is not { } model || _certifiedVolume is not { } volume
            || _certifiedOwner is not { } owner || FileRows.SelectedItem is not FileRow selected) return;
        long revision = _fileRevision;
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(_stop, session.Lifetime);
        if (kind == PreviewKind.Pdf && !IsNamedPdf(selected)) return;
        if (useNamedVault && (kind is not PreviewKind.Text || selected.VerifiedName is null)) return;
        byte[] pass = !useNamedVault && PreviewPassword.Text is { Length: > 0 and <= 256 } input ? Encoding.UTF8.GetBytes(input) : [];
        byte[] vaultPassphrase = useNamedVault && NamedVaultPassphrase.Text is { Length: > 0 and <= 1024 } unlock
            ? Encoding.UTF8.GetBytes(unlock) : [];
        V8VaultConsentSnapshot? usedConsent = null;
        try
        {
            ClearPreview();
            _previewOperation = stop;
            if (useNamedVault)
            {
                if (vaultPassphrase.Length == 0) throw new InvalidDataException();
                usedConsent = await session.Client.GetVaultConsentAsync(session.State.DeploymentId, session.State.UserId, stop.Token);
                if (usedConsent is not { Enabled: true } || !CanShow()) throw new InvalidDataException();
                using var opened = await session.Client.UnlockLocalVaultAsync(usedConsent, vaultPassphrase, stop.Token);
                pass = opened?.CopySecret(V8VaultSecretKind.Slot, volume.SlotId) ?? [];
            }
            if (pass.Length == 0) throw new InvalidDataException();
            if (selected.VerifiedName is not null && kind is PreviewKind.Video) return;
            var reader = (selected.VerifiedName is { } named
                ? await model.OpenCertifiedNamedVolumeFileAsync(volume, owner, named, selected.CatalogRevision, pass, stop.Token)
                : await model.OpenCertifiedVolumeFileAsync(volume, owner, selected.Hint, pass, stop.Token))
                ?? throw new InvalidDataException();
            if (kind == PreviewKind.Video)
            {
                Stream? pending = RemoteFilePreviewService.OpenPinnedV8Preview(reader);
                try
                {
                    try { await V8SelfContainedMp4.VerifyAsync(pending, stop.Token); }
                    catch (InvalidDataException ex)
                    {
                        if (CanShow()) PreviewStatus.Text = ex.Message;
                        return;
                    }
                    if (!CanShow()) return;
                    _previewVideo = pending;
                    pending = null;
                    VideoPanel.IsVisible = DismissPreview.IsEnabled = true;
                    PreviewStatus.Text = "所有者の署名を照合済み: " + selected;
                    PreviewVideo.Input = _previewVideo;
                }
                finally { pending?.Dispose(); }
                return;
            }

            using var ownedReader = reader;
            bool pdf = kind == PreviewKind.Pdf;
            bool image = kind == PreviewKind.Image || pdf;
            int pageCount = 0;
            if (pdf && (reader.Length < 0 || reader.Length > PdfPreviewLimit))
            {
                if (CanShow()) PreviewStatus.Text = "PDFプレビューの上限は 8 MiB です。";
                return;
            }
            BufferedPreviewBudget.Lease? fileReservation = pdf ? null
                : DesktopPreviewSettings.Budget.ReserveFile(reader.Length, image, v8: true);
            byte[] bytes = [];
            bool retainPdf = false;
            try
            {
                bytes = new byte[checked((int)reader.Length)];
                for (int offset = 0; offset < bytes.Length;)
                {
                    int count = await reader.ReadAsync(offset, bytes.AsMemory(offset), stop.Token);
                    if (count <= 0) throw new EndOfStreamException();
                    offset += count;
                }
                stop.Token.ThrowIfCancellationRequested();
                if (image)
                {
                    Bitmap? bitmap;
                    ImagePreviewDecoder.OwnedPreviewBitmap? owned = null;
                    try
                    {
                        if (pdf)
                        {
                            var page = await Task.Run(() => PdfPreviewDecoder.Render(bytes, 0), stop.Token);
                            bitmap = page.Image;
                            pageCount = page.Count;
                        }
                        else
                        {
                            owned = await Task.Run(() => ImagePreviewDecoder.DecodeOwned(bytes,
                                DesktopPreviewSettings.Budget, true, out _), stop.Token);
                            bitmap = owned.Bitmap;
                        }
                    }
                    catch (Exception ex) when (ex is ArgumentException or InvalidDataException or InvalidOperationException or NotSupportedException)
                    {
                        if (CanShow()) PreviewStatus.Text = pdf ? "PDFの先頭ページを表示できません。" : "画像を表示できません。PNG/JPEG と画像サイズを確認してください。";
                        return;
                    }
                    if (!CanShow()) { if (owned is not null) owned.Dispose(); else bitmap.Dispose(); return; }
                    _ownedPreviewBitmap = owned;
                    _previewBitmap = bitmap;
                    PreviewImage.Source = bitmap;
                    PreviewImage.IsVisible = true;
                }
                else
                {
                    if (usedConsent is { } consent)
                    {
                        var current = await session.Client.GetVaultConsentAsync(consent.DeploymentId, consent.UserId, stop.Token);
                        if (current is not { Enabled: true } || current.Revision != consent.Revision)
                            throw new InvalidDataException();
                    }
                    string text = DecodeText(bytes);
                    if (!CanShow()) return;
                    _textReservation = fileReservation;
                    fileReservation = null;
                    PreviewText.Text = text;
                    PreviewText.IsVisible = true;
                }
                PreviewScroll.IsVisible = DismissPreview.IsEnabled = true;
                if (pdf)
                {
                    var pages = new PdfPages(selected, bytes, pageCount);
                    _pdfPages = pages;
                    retainPdf = true;
                    UpdatePdfPageControls(pages);
                }
                PreviewStatus.Text = "所有者の署名を照合済み: " + selected;
            }
            finally { if (!retainPdf) CryptographicOperations.ZeroMemory(bytes); fileReservation?.Dispose(); }
        }
        catch (OperationCanceledException) { }
        catch (BufferedPreviewLimitException ex) { if (CanShow()) PreviewStatus.Text = ex.Message; }
        catch (Exception ex) when (ex is InvalidDataException or ArgumentException or CryptographicException
            or HttpRequestException or IOException or InvalidOperationException)
        {
            if (CanShow()) PreviewStatus.Text = useNamedVault
                ? "保管庫から開けませんでした。利用設定・パスワード・このスロットの登録を確認してください。"
                : "開けませんでした。署名・世代・受け取り用パスワードを確認してください。";
        }
        finally
        {
            if (ReferenceEquals(_previewOperation, stop)) _previewOperation = null;
            CryptographicOperations.ZeroMemory(pass);
            CryptographicOperations.ZeroMemory(vaultPassphrase);
        }

        bool CanShow() => Current && revision == _fileRevision && !stop.IsCancellationRequested
            && ReferenceEquals(_previewOperation, stop) && ReferenceEquals(_model, model)
            && ReferenceEquals(FileRows.SelectedItem, selected);
    });

    private static string DecodeText(ReadOnlySpan<byte> bytes)
    {
        if (bytes.StartsWith(new byte[] { 0xef, 0xbb, 0xbf })) bytes = bytes[3..];
        string text = new UTF8Encoding(false, true).GetString(bytes);
        if (text.Any(c => char.IsControl(c) && c is not ('\r' or '\n' or '\t'))) throw new InvalidDataException();
        return text;
    }

    private sealed record FileRow(V8ReceivedFileHint Hint, V8VerifiedNamespaceEntry? VerifiedName = null, long CatalogRevision = 0)
    {
        public override string ToString() => VerifiedName?.RelativePath ?? $"{Hint.FileId:D} / 世代 {Hint.ContentGeneration}";
    }
}
