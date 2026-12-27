using System.Security.Cryptography;
using System.Text;
using CistaNAS.Client.Api;
using CistaNAS.Mobile.Core.Services;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Shared.Media;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CistaNAS.Mobile.Core.ViewModels;

public sealed partial class V8ReceiverSlotsViewModel
{
    internal const int ReceivedPreviewLimit = 64 * 1024;
    private const int ReceivedPdfLimit = 8 * 1024 * 1024;
    private CancellationTokenSource? _previewStop;
    private BufferedPreviewBudget.Lease? _receivedPreviewReservation;
    public BufferedPreviewBudget PreviewBudget => app.PreviewBudget;
    private V8ReadOnlyFileContent? _openReceivedPdf;
    private V8ReadOnlyFileContent? _openReceivedVideo;
    [ObservableProperty] private bool _hasReceivedVideoCandidate;
    [ObservableProperty] private bool _hasNamedReceivedPdf;
    [ObservableProperty] private bool _hasNamedReceivedExport;
    [ObservableProperty] private string _receivedExportWarning = "";
    [ObservableProperty] private bool _hasReceivedImage;
    [ObservableProperty] private V8ReceivedFileCandidateRow? _selectedReceivedFile;
    [ObservableProperty] private bool _hasSelectedReceivedFile;
    [ObservableProperty] private string _receivedPreviewPassword = "";
    [ObservableProperty] private string _receivedPreviewVaultPassphrase = "";
    [ObservableProperty] private bool _hasReceivedPreview;
    [ObservableProperty] private string _receivedPreview = "";
    [ObservableProperty] private string _receivedPreviewStatus = "";

    partial void OnSelectedReceivedFileChanged(V8ReceivedFileCandidateRow? value)
    {
        HasSelectedReceivedFile = value is not null;
        HasReceivedVideoCandidate = value is { VerifiedName: null };
        HasNamedReceivedExport = value?.VerifiedName is not null;
        HasNamedReceivedPdf = value?.VerifiedName is { } named
            && string.Equals(Path.GetExtension(named.RelativePath), ".pdf", StringComparison.OrdinalIgnoreCase);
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
        var pdf = _openReceivedPdf;
        _openReceivedPdf = null;
        pdf?.Dispose();
        var video = _openReceivedVideo;
        _openReceivedVideo = null;
        video?.Dispose();
        ReceivedPreviewPassword = ReceivedPreviewVaultPassphrase = "";
        HasReceivedPreview = HasReceivedImage = false;
        ReceivedPreview = ReceivedPreviewStatus = "";
        Interlocked.Exchange(ref _receivedPreviewReservation, null)?.Dispose();
    }

    [RelayCommand]
    private Task OpenReceivedPreviewAsync(CancellationToken ct) => OpenPreviewCoreAsync(null, null, false, ct);

    [RelayCommand]
    private Task OpenReceivedPreviewWithVaultAsync(CancellationToken ct) => OpenPreviewCoreAsync(null, null, true, ct);

    // The view owns a decoded image only after show succeeds. The model never retains file bytes.
    public Task OpenReceivedImagePreviewAsync(Func<byte[], IDisposable> decode, Action<IDisposable> show,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(decode);
        ArgumentNullException.ThrowIfNull(show);
        return OpenPreviewCoreAsync(decode, show, false, ct);
    }

    [RelayCommand]
    private Task OpenReceivedVideoAsync(CancellationToken ct) => RunSessionBusyAsync(async () =>
    {
        if (_scope is not { } scope || _discovery is not { } discovery || !IsBound
            || _certifiedSelection is not { } volume || _certifiedOwner is not { } owner
            || SelectedReceivedFile is not { VerifiedName: null } selected
            || !ReceivedFiles.Contains(selected)) return;
        using var operation = BeginOperation(app, ct);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(operation.Cancellation, scope.Cancellation);
        long revision = _receivedInputRevision;
        byte[] password = [];
        V8PinnedFileReader? reader = null;
        V8ReadOnlyFileContent? local = null;
        try
        {
            try
            {
                if (ReceivedPreviewPassword.Length is > 0 and <= 256)
                    password = Encoding.UTF8.GetBytes(ReceivedPreviewPassword);
            }
            finally { ClearReceivedPreview(); }
            _previewStop = stop;
            if (password.Length == 0) throw new InvalidDataException();
            var hint = new CistaNasV8SigningIdentityClient.V8ReceivedFileHint(selected.FileId, selected.Generation);
            reader = await discovery.OpenCertifiedVolumeFileAsync(volume, owner, hint, password,
                stop.Token, allowAuthenticatedRamCache: true) ?? throw new InvalidDataException();
            CryptographicOperations.ZeroMemory(password);
            if (!IsCurrent()) return;
            local = new V8ReadOnlyFileContent(selected.FileId.ToString("D") + ".mp4", reader);
            reader = null;
            try { await V8SelfContainedMp4.VerifyAsync(local.Length, local.ReadAsync, stop.Token); }
            catch (InvalidDataException ex)
            {
                Publish(() => ReceivedPreviewStatus = ex.Message);
                return;
            }
            if (!IsCurrent()) return;
            if (!await app.Viewer.LaunchAsync(local))
            {
                Publish(() => ReceivedPreviewStatus = "この端末では MP4 をアプリ内表示できません。");
                return;
            }
            if (!IsCurrent()) return;
            var opened = local;
            Publish(() =>
            {
                _openReceivedVideo = opened;
                local = null;
                ReceivedPreviewStatus = "所有者の署名を照合済み: " + selected.Label;
            });
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) when (ex is InvalidDataException or ArgumentException or CryptographicException
            or HttpRequestException or IOException or InvalidOperationException or NotSupportedException)
        {
            Publish(() => ReceivedPreviewStatus = "MP4を開けませんでした。署名・世代・受け取り用パスワードを確認してください。");
        }
        finally
        {
            if (ReferenceEquals(_previewStop, stop)) _previewStop = null;
            local?.Dispose();
            reader?.Dispose();
            CryptographicOperations.ZeroMemory(password);
        }

        bool IsCurrent() => !stop.IsCancellationRequested && scope.IsCurrent
            && ReferenceEquals(_previewStop, stop) && ReferenceEquals(_discovery, discovery)
            && revision == _receivedInputRevision && ReferenceEquals(SelectedReceivedFile, selected);

        void Publish(Action update) => operation.Commit(() =>
        {
            if (IsCurrent()) update();
        });
    });

    public enum ReceivedExportResult { Saved, Cancelled, Failed, CleanupFailed }

    public Task ExportNamedReceivedFileAsync(
        Func<string, Func<Task<ReadOnlyFileContent>>, CancellationToken, Task<ReceivedExportResult>> export,
        CancellationToken ct = default) => RunSessionBusyAsync(async () =>
    {
        if (_scope is not { } scope || _discovery is not { } discovery || !IsBound
            || _certifiedSelection is not { } volume || _certifiedOwner is not { } owner
            || SelectedReceivedFile is not { VerifiedName: { } name } selected
            || !ReceivedFiles.Contains(selected)) return;
        string leaf = Path.GetFileName(name.RelativePath);
        if (string.IsNullOrEmpty(leaf) || leaf is "." or ".." || leaf.Contains('\\')) return;
        ReceivedExportWarning = "";
        using var operation = BeginOperation(app, ct);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(operation.Cancellation, scope.Cancellation);
        long revision = _receivedInputRevision;
        byte[] password = [];
        try
        {
            try
            {
                if (ReceivedPreviewPassword.Length is > 0 and <= 256)
                    password = Encoding.UTF8.GetBytes(ReceivedPreviewPassword);
            }
            finally { ClearReceivedPreview(); }
            _previewStop = stop;
            if (password.Length == 0) throw new InvalidDataException();
            var result = await export(leaf, OpenVerified, stop.Token);
            if (result == ReceivedExportResult.CleanupFailed)
            {
                // Tell the user about a possible incomplete copy even if selection changed mid-save.
                ReceivedExportWarning = "保存を確認できず、新しく作成したファイルも削除できませんでした。保存先を確認してください。";
                return;
            }
            if (IsCurrent()) operation.Commit(() =>
            {
                if (!IsCurrent()) return;
                ReceivedPreviewStatus = result switch
                {
                    ReceivedExportResult.Saved => "保存しました。保存先から読み戻して内容を確認済みです。",
                    ReceivedExportResult.Cancelled => "保存をキャンセルしました。",
                    _ => "保存できませんでした。端末内の書き込み可能なフォルダーを選んでください。"
                };
            });
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) when (ex is InvalidDataException or ArgumentException or CryptographicException
            or HttpRequestException or IOException or InvalidOperationException)
        {
            if (IsCurrent()) operation.Commit(() =>
            {
                if (IsCurrent()) ReceivedPreviewStatus = "保存できませんでした。署名・世代・受け取り用パスワードを確認してください。";
            });
        }
        finally
        {
            if (ReferenceEquals(_previewStop, stop)) _previewStop = null;
            CryptographicOperations.ZeroMemory(password);
        }

        bool IsCurrent() => !stop.IsCancellationRequested && scope.IsCurrent
            && ReferenceEquals(_previewStop, stop) && ReferenceEquals(_discovery, discovery)
            && revision == _receivedInputRevision && ReferenceEquals(SelectedReceivedFile, selected);

        async Task<ReadOnlyFileContent> OpenVerified()
        {
            if (!IsCurrent()) throw new OperationCanceledException(stop.Token);
            V8PinnedFileReader? reader = null;
            try
            {
                reader = await discovery.OpenCertifiedNamedVolumeFileAsync(volume, owner, name,
                    selected.CatalogRevision, password, stop.Token) ?? throw new InvalidDataException();
                if (!IsCurrent()) throw new OperationCanceledException(stop.Token);
                var content = new V8ReadOnlyFileContent(leaf, reader);
                reader = null;
                return content;
            }
            finally
            {
                reader?.Dispose();
                CryptographicOperations.ZeroMemory(password);
            }
        }
    });

    public Task OpenReceivedPdfAsync(CancellationToken ct = default) => RunSessionBusyAsync(async () =>
    {
        if (_scope is not { } scope || _discovery is not { } discovery || !IsBound
            || _certifiedSelection is not { } volume || _certifiedOwner is not { } owner
            || SelectedReceivedFile is not { VerifiedName: { } name } selected
            || !ReceivedFiles.Contains(selected) || !HasNamedReceivedPdf) return;
        using var operation = BeginOperation(app, ct);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(operation.Cancellation, scope.Cancellation);
        long revision = _receivedInputRevision;
        byte[] password = [];
        V8PinnedFileReader? reader = null;
        V8ReadOnlyFileContent? local = null;
        try
        {
            try
            {
                if (ReceivedPreviewPassword.Length is > 0 and <= 256)
                    password = Encoding.UTF8.GetBytes(ReceivedPreviewPassword);
            }
            finally { ClearReceivedPreview(); }
            _previewStop = stop;
            if (password.Length == 0) throw new InvalidDataException();
            reader = await discovery.OpenCertifiedNamedVolumeFileAsync(volume, owner, name,
                selected.CatalogRevision, password, stop.Token) ?? throw new InvalidDataException();
            CryptographicOperations.ZeroMemory(password);
            if (!IsCurrent()) return;
            if (reader.Length > ReceivedPdfLimit)
            {
                Publish(() => ReceivedPreviewStatus = "PDFプレビューの上限は 8 MiB です。");
                return;
            }
            local = new V8ReadOnlyFileContent(name.RelativePath, reader);
            reader = null; // wrapper now owns the authenticated reader
            if (!await app.Viewer.LaunchAsync(local))
                throw new NotSupportedException("この端末ではアプリ内PDF表示を利用できません。");
            if (!IsCurrent()) return;
            var opened = local;
            Publish(() =>
            {
                _openReceivedPdf = opened;
                local = null; // the registry disposes on native close; the selection can cancel it
                ReceivedPreviewStatus = "署名を照合済み: " + selected.Label;
            });
        }
        catch (OperationCanceledException) { }
        catch (NotSupportedException)
        {
            Publish(() => ReceivedPreviewStatus = "この端末ではアプリ内PDF表示を利用できません。Android 8以降が必要です。");
        }
        catch (Exception ex) when (ex is InvalidDataException or ArgumentException or CryptographicException
            or HttpRequestException or IOException or InvalidOperationException)
        {
            Publish(() => ReceivedPreviewStatus = "PDFを開けませんでした。署名・世代・受け取り用パスワードを確認してください。");
        }
        finally
        {
            if (ReferenceEquals(_previewStop, stop)) _previewStop = null;
            local?.Dispose();
            reader?.Dispose();
            CryptographicOperations.ZeroMemory(password);
        }

        bool IsCurrent() => !stop.IsCancellationRequested && scope.IsCurrent
            && ReferenceEquals(_previewStop, stop) && ReferenceEquals(_discovery, discovery)
            && revision == _receivedInputRevision && ReferenceEquals(SelectedReceivedFile, selected);

        void Publish(Action update) => operation.Commit(() =>
        {
            if (IsCurrent()) update();
        });
    });

    private Task OpenPreviewCoreAsync(Func<byte[], IDisposable>? decode, Action<IDisposable>? show,
        bool useVault, CancellationToken ct) => RunSessionBusyAsync(async () =>
    {
        if (useVault && !CanUseVault || _scope is not { } scope || _discovery is not { } discovery || _identity is not { } identity || !IsBound
            || _certifiedSelection is not { } volume || _certifiedOwner is not { } owner
            || SelectedReceivedFile is not { } selected || !ReceivedFiles.Contains(selected))
            return;

        using var operation = BeginOperation(app, ct);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(operation.Cancellation, scope.Cancellation);
        byte[] password = [], vaultPassphrase = [];
        V8VaultConsentSnapshot? usedConsent = null;
        long revision = _receivedInputRevision;
        try
        {
            try
            {
                if (useVault && ReceivedPreviewVaultPassphrase.Length is > 0 and <= 1024)
                    vaultPassphrase = Encoding.UTF8.GetBytes(ReceivedPreviewVaultPassphrase);
                else if (!useVault && ReceivedPreviewPassword.Length is > 0 and <= 256)
                    password = Encoding.UTF8.GetBytes(ReceivedPreviewPassword);
            }
            finally { ClearReceivedPreview(); }
            _previewStop = stop;
            scope.EnsureCurrent();
            if (useVault)
            {
                if (vaultPassphrase.Length == 0) throw new InvalidDataException();
                usedConsent = await scope.Client.GetVaultConsentAsync(identity.DeploymentId, identity.UserId, stop.Token);
                if (usedConsent is not { Enabled: true }) throw new InvalidDataException();
                using var opened = await scope.Client.UnlockLocalVaultAsync(usedConsent, vaultPassphrase, stop.Token);
                password = opened?.CopySecret(V8VaultSecretKind.Slot, volume.SlotId) ?? [];
                CryptographicOperations.ZeroMemory(vaultPassphrase);
                scope.EnsureCurrent();
            }
            if (password.Length == 0) throw new InvalidDataException();
            var hint = new CistaNasV8SigningIdentityClient.V8ReceivedFileHint(selected.FileId, selected.Generation);
            using var reader = (selected.VerifiedName is { } name
                ? await discovery.OpenCertifiedNamedVolumeFileAsync(volume, owner, name, selected.CatalogRevision, password, stop.Token)
                : await discovery.OpenCertifiedVolumeFileAsync(volume, owner, hint, password, stop.Token))
                ?? throw new InvalidDataException();
            CryptographicOperations.ZeroMemory(password);
            // Retain the existing stage-until-current reader wrapper for buffered previews.
            using var content = new V8ReadOnlyFileContent(selected.FileId.ToString("D") + ".txt", reader);
            BufferedPreviewBudget.Lease? fileReservation = PreviewBudget.ReserveFile(content.Length, decode is not null, v8: true);
            byte[] bytes = [];
            try
            {
                bytes = new byte[checked((int)content.Length)];
                for (int offset = 0; offset < bytes.Length;)
                {
                    int count = await content.ReadAsync(offset, bytes.AsMemory(offset), stop.Token);
                    if (count <= 0) throw new EndOfStreamException();
                    offset += count;
                }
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
                    if (usedConsent is { } used)
                    {
                        var current = await scope.Client.GetVaultConsentAsync(used.DeploymentId, used.UserId, stop.Token);
                        if (current is not { Enabled: true } || current.Revision != used.Revision)
                            throw new InvalidDataException();
                    }
                    string preview = DecodeReceivedPreview(bytes, bytes.Length);
                    Publish(() =>
                    {
                        _receivedPreviewReservation = fileReservation;
                        fileReservation = null;
                        ReceivedPreview = preview;
                        HasReceivedPreview = true;
                        ReceivedPreviewStatus = "所有者の署名を照合済み: " + selected.Label;
                    });
                }
            }
            finally { CryptographicOperations.ZeroMemory(bytes); fileReservation?.Dispose(); }
        }
        catch (OperationCanceledException) { }
        catch (BufferedPreviewLimitException ex) { Publish(() => ReceivedPreviewStatus = ex.Message); }
        catch (Exception ex) when (ex is InvalidDataException or ArgumentException or CryptographicException
            or HttpRequestException or IOException or InvalidOperationException)
        {
            Publish(() => ReceivedPreviewStatus = useVault
                ? "開けませんでした。保管庫の設定・パスフレーズ・選択したスロットの項目を確認してください。"
                : "開けませんでした。署名・世代・受け取り用パスワードを確認してください。");
        }
        finally
        {
            if (ReferenceEquals(_previewStop, stop)) _previewStop = null;
            CryptographicOperations.ZeroMemory(password);
            CryptographicOperations.ZeroMemory(vaultPassphrase);
        }

        void Publish(Action update) => operation.Commit(() =>
        {
            if (stop.IsCancellationRequested || !scope.IsCurrent
                || !ReferenceEquals(_previewStop, stop) || !ReferenceEquals(_discovery, discovery)
                || revision != _receivedInputRevision || !ReferenceEquals(SelectedReceivedFile, selected)) return;
            update();
        });
    });

    internal static string DecodeReceivedPreview(ReadOnlySpan<byte> bytes, int limit = ReceivedPreviewLimit)
    {
        if (bytes.Length > limit) throw new InvalidDataException();
        if (bytes.StartsWith(new byte[] { 0xef, 0xbb, 0xbf })) bytes = bytes[3..];
        string text = new UTF8Encoding(false, true).GetString(bytes);
        if (text.Any(c => char.IsControl(c) && c is not ('\r' or '\n' or '\t'))) throw new InvalidDataException();
        return text;
    }
}
