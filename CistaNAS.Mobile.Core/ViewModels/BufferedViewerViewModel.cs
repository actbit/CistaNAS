using System.Security.Cryptography;
using CistaNAS.Mobile.Core.Services;
using CistaNAS.Shared.Media;

namespace CistaNAS.Mobile.Core.ViewModels;

/// <summary>戻る・ログアウトで読み取りを止め、遅れた結果を破棄するRAM表示画面。</summary>
public abstract class BufferedViewerViewModel(AppServices app, FileBrowserViewModel browser, FileItem item, bool image)
    : BusyViewModelBase, IDisposable
{
    private CancellationTokenSource? _load;
    private CancellationTokenRegistration _clearOnCancel;
    private long _version;
    private bool _disposed;
    private readonly object _previewGate = new();
    private BufferedPreviewBudget.Lease? _lease;
    public BufferedPreviewBudget PreviewBudget => app.PreviewBudget;
    public string FileName => item.Name;
    public override string Title => item.Name;

    public override async void OnNavigatedTo()
    {
        if (_disposed) return;
        CancelLoad();
        long version = ++_version;
        _load = CancellationTokenSource.CreateLinkedTokenSource(app.SessionCancellation);
        var ct = _load.Token;
        _clearOnCancel = ct.Register(ClearAndRelease);
        IsBusy = true;
        Error = null;
        try
        {
            var (bytes, reservation) = await app.BufferedFiles.ReadForPreviewAsync(browser.VolumeName, item.Name, item.FullPath,
                browser.IsE2ee, item.ServerMeta, item.E2eeEntry, app.PreviewBudget, image, ct);
            bool transferred = false, retained = false;
            try
            {
                lock (_previewGate)
                {
                    ct.ThrowIfCancellationRequested();
                    if (_disposed || version != _version) return;
                    _lease = reservation;
                    retained = true;
                    try { transferred = ShowContent(bytes); }
                    catch { ClearAndRelease(); throw; }
                    if (ct.IsCancellationRequested) ClearAndRelease();
                }
            }
            finally
            {
                if (!transferred) CryptographicOperations.ZeroMemory(bytes);
                if (!retained) reservation.Dispose();
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (Exception ex) { if (!_disposed && !ct.IsCancellationRequested && version == _version) Error = FriendlyError(ex); }
        finally { if (version == _version) IsBusy = false; }
    }

    /// <returns>バッファの所有権を画面へ移した場合はtrue。</returns>
    protected abstract bool ShowContent(byte[] bytes);
    protected abstract void ClearContent();

    private void CancelLoad()
    {
        _load?.Cancel();
        _clearOnCancel.Dispose();
        _load?.Dispose();
        _load = null;
        ClearAndRelease();
    }

    private void ClearAndRelease()
    {
        lock (_previewGate)
        {
            ClearContent();
            _lease?.Dispose();
            _lease = null;
        }
    }

    public override void OnNavigatedFrom()
    {
        ++_version;
        CancelLoad();
        IsBusy = false;
    }

    public void Dispose() { if (_disposed) return; _disposed = true; OnNavigatedFrom(); }
}
