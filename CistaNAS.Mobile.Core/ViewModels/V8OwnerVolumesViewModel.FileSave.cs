using System.Net;
using System.Security.Cryptography;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto.V8;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CistaNAS.Mobile.Core.ViewModels;

public sealed partial class V8OwnerVolumesViewModel
{
    public sealed record FileSource(Stream Stream, long Length, IDisposable? PickerFile = null) : IAsyncDisposable
    {
        public async ValueTask DisposeAsync()
        {
            try { await Stream.DisposeAsync(); }
            finally { PickerFile?.Dispose(); }
        }
    }
    private CistaNasV8SigningIdentityClient.OwnerFileSaveDraft? _fileDraft;
    private bool _admittedFile;
    private int _nextFileChunk;
    private bool _commitAttempted;
    private CistaNasV8SigningIdentityClient.ConfirmedOwnerFileSave? _fileAwaitingProof;
    private CistaNasV8SigningIdentityClient.SignedOwnerFileMetadata? _pendingFileProof;
    [ObservableProperty] private string _fileSigningPassword = "";
    [ObservableProperty, NotifyPropertyChangedFor(nameof(CanPrepareFile))] private bool _hasFileAwaitingProof;
    [ObservableProperty] private bool _needsFileSigningPassword;
    public bool CanPrepareFile => !HasFileDraft && !HasFileAwaitingProof;
    [ObservableProperty] private string _filePassword = "";
    [ObservableProperty] private string _filePrepared = "";
    [ObservableProperty] private string _fileStatus = "";
    [ObservableProperty, NotifyPropertyChangedFor(nameof(CanPrepareFile))] private bool _hasFileDraft;

    public Task PrepareFileAsync(Func<CancellationToken, Task<FileSource?>> pick, CancellationToken ct = default)
        => Operate(ct, async (scope, op, stop) =>
        {
            if (_owner is not { } owner || SelectedId is not { } volumeId || !CanPrepareFile) return;
            byte[] secret = [];
            try
            {
                string entered = FilePassword;
                op.Commit(() => { scope.EnsureCurrent(); FilePassword = ""; FileStatus = ""; });
                secret = Utf8.GetBytes(entered);
                if (secret.Length == 0)
                {
                    op.Commit(() => FileStatus = "ボリュームパスワードを入力してください。");
                    return;
                }
                if (!await scope.Client.IsOwnerFileSaveAvailableAsync(owner, stop))
                {
                    op.Commit(() => FileStatus = "この接続先ではV8ファイル保存を利用できません。");
                    return;
                }
                var volume = await scope.Client.ReadOwnOwnerVolumeAsync(owner, volumeId, stop)
                    ?? throw new InvalidOperationException();
                var source = await pick(stop);
                if (source is null)
                {
                    op.Commit(() => FileStatus = "ファイル選択を取り消しました。");
                    return;
                }
                await using var ownedSource = source;
                var stream = ownedSource.Stream;
                stop.ThrowIfCancellationRequested();
                var target = new V8FileDekContext(volume.Scope.DeploymentId, volumeId,
                    Guid.NewGuid(), volume.Scope.KeyEpoch);
                var draft = await Task.Run(() => scope.Client.PrepareOwnerFileFromStreamAsync(owner, volume,
                    target, Guid.NewGuid(), 0, stream, source.Length, secret, stop), stop);
                op.Commit(() =>
                {
                    scope.EnsureCurrent();
                    _fileDraft = draft;
                    HasFileDraft = true;
                    FilePrepared = $"未送信: {source.Length:N0} バイト、保存先 {volumeId:D}、ファイル ID {target.FileId:D}";
                    FileStatus = "保存先を確認してから送信してください。";
                });
            }
            catch (Exception ex) when (ex is ArgumentException or IOException or CryptographicException
                or NotSupportedException or InvalidOperationException)
            {
                if (!stop.IsCancellationRequested)
                    op.Commit(() => FileStatus = "準備できませんでした。接続先、パスワード、ファイルサイズを確認してください。");
            }
            finally { CryptographicOperations.ZeroMemory(secret); }
        });

    [RelayCommand]
    private Task SaveFileAsync(CancellationToken ct) => Operate(ct, async (scope, op, stop) =>
    {
        if (_owner is not { } owner || _fileDraft is not { } draft) return;
        try
        {
            op.Commit(() => FileStatus = "保存中です。");
            if (!_admittedFile)
            {
                await scope.Client.BeginOwnerFileSaveAsync(owner, draft, stop);
                op.Commit(() => _admittedFile = true);
            }
            while (_nextFileChunk < draft.ChunkCount)
            {
                await scope.Client.StageOwnerFileChunkAsync(owner, draft, _nextFileChunk, stop);
                op.Commit(() => _nextFileChunk++);
            }
            // A transport or intermediary can produce an error response even after publication.
            // Once commit may have reached the server, only replay the original operation.
            op.Commit(() => _commitAttempted = true);
            var confirmed = await scope.Client.ConfirmOwnerFileSaveAsync(owner, draft, stop);
            op.Commit(() =>
            {
                scope.EnsureCurrent();
                ResetFileSave();
                _fileAwaitingProof = confirmed;
                HasFileAwaitingProof = NeedsFileSigningPassword = true;
                FileStatus = $"データは保存済みです。共有用の署名は未確認です。ファイル ID: {draft.File.FileId:D}、世代: {confirmed.Receipt.Generation}";
            });
        }
        catch (Exception ex) when (ex is IOException or HttpRequestException or OperationCanceledException
            or InvalidDataException or InvalidOperationException or ArgumentException)
        {
            if (stop.IsCancellationRequested) return;
            op.Commit(() =>
            {
                scope.EnsureCurrent();
                var code = (ex as HttpRequestException)?.StatusCode;
                if (!_commitAttempted && (ex is InvalidOperationException or ArgumentException
                    || code is { } http && (int)http < 500
                        && http is not (HttpStatusCode.RequestTimeout or HttpStatusCode.TooManyRequests)))
                {
                    ResetFileSave();
                    FileStatus = "保存を続けられません。接続先、権限、容量を確認してください。";
                }
                else FileStatus = "保存結果を確認できません。同じ保存だけを再試行できます。";
            });
        }
    });

    [RelayCommand]
    private Task PublishFileProofAsync(CancellationToken ct) => Operate(ct, async (scope, op, stop) =>
    {
        if (_owner is not { } owner || _fileAwaitingProof is not { } confirmed) return;
        try
        {
            string entered = FileSigningPassword;
            op.Commit(() => FileSigningPassword = "");
            if (_pendingFileProof is null)
            {
                if (entered.Length is < 1 or > 1024)
                {
                    op.Commit(() => FileStatus = "データは保存済みです。署名用パスワードを入力してください。");
                    return;
                }
                byte[] secret = Utf8.GetBytes(entered);
                try
                {
                    var signed = await Task.Run(() => scope.Client.SignConfirmedOwnerFileMetadata(owner,
                        confirmed, secret, stop), stop);
                    op.Commit(() =>
                    {
                        scope.EnsureCurrent();
                        _pendingFileProof = signed;
                        NeedsFileSigningPassword = false;
                    });
                }
                finally { CryptographicOperations.ZeroMemory(secret); }
            }
            if (_pendingFileProof is not { } proof) return;
            await scope.Client.PublishConfirmedOwnerFileProofAsync(owner, confirmed, proof, stop);
            op.Commit(() =>
            {
                scope.EnsureCurrent();
                ClearFileProof();
                FileStatus = $"データと共有用署名の保存を確認しました。ファイル ID: {confirmed.Draft.File.FileId:D}、世代: {confirmed.Receipt.Generation}";
            });
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or HttpRequestException
            or CryptographicException or InvalidDataException or InvalidOperationException or OperationCanceledException)
        {
            if (!stop.IsCancellationRequested)
                op.Commit(() => FileStatus = _pendingFileProof is null
                    ? "データは保存済みです。署名用パスワードを確認してください。"
                    : "データは保存済みです。共有用署名を確認できません。同じ署名だけを再試行できます。");
        }
    });

    [RelayCommand]
    private void StopFileProof()
    {
        if (IsBusy || _fileAwaitingProof is null) return;
        ClearFileProof();
        FileStatus = "データは保存済みです。共有用署名は確認せずに終了しました。";
    }

    private void ClearFileProof()
    {
        _fileAwaitingProof = null;
        _pendingFileProof = null;
        FileSigningPassword = "";
        HasFileAwaitingProof = NeedsFileSigningPassword = false;
    }

    private void ResetFileSave()
    {
        ClearFileProof();
        _fileDraft = null;
        _admittedFile = false;
        _nextFileChunk = 0;
        _commitAttempted = false;
        HasFileDraft = false;
        FilePrepared = "";
    }
}
