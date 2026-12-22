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
    [ObservableProperty] private string _fileSigningPassword = "";
    [ObservableProperty] private bool _needsFileSigningPassword;
    public bool CanPrepareFile => !HasFileDraft;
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
                if (!await scope.Client.IsSignedOwnerFileSaveAvailableAsync(owner, stop))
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
                    HasFileDraft = NeedsFileSigningPassword = true;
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
        if (!draft.IsAtomicSigned)
        {
            byte[] secret = [];
            try
            {
                string entered = FileSigningPassword;
                op.Commit(() => FileSigningPassword = "");
                if (entered.Length is < 1 or > 1024)
                {
                    op.Commit(() => FileStatus = "署名用パスワードを入力してください。まだ送信していません。");
                    return;
                }
                secret = Utf8.GetBytes(entered);
                var signed = await Task.Run(() => scope.Client.SignPreparedOwnerFileSave(owner, draft, secret, stop), stop);
                op.Commit(() =>
                {
                    scope.EnsureCurrent();
                    _fileDraft = signed;
                    NeedsFileSigningPassword = false;
                });
                draft = signed;
            }
            catch (Exception ex) when (ex is ArgumentException or CryptographicException or InvalidDataException)
            {
                if (!stop.IsCancellationRequested)
                    op.Commit(() => FileStatus = "署名用パスワードを確認してください。まだ送信していません。");
                return;
            }
            finally { CryptographicOperations.ZeroMemory(secret); }
        }

        try
        {
            op.Commit(() => FileStatus = "ファイルと共有用署名を保存中です。");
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
            var receipt = await scope.Client.CommitOwnerFileSaveAsync(owner, draft, stop);
            op.Commit(() =>
            {
                scope.EnsureCurrent();
                ResetFileSave();
                FileStatus = $"データと共有用署名の保存を確認しました。ファイル ID: {draft.File.FileId:D}、世代: {receipt.Generation}";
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

    private void ResetFileSave()
    {
        FileSigningPassword = "";
        NeedsFileSigningPassword = false;
        _fileDraft = null;
        _admittedFile = false;
        _nextFileChunk = 0;
        _commitAttempted = false;
        HasFileDraft = false;
        FilePrepared = "";
    }
}
