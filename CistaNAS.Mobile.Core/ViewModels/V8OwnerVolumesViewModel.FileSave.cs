using System.Net;
using System.Collections.ObjectModel;
using System.Security.Cryptography;
using CistaNAS.Client.Api;
using CistaNAS.Mobile.Core.Services;
using CistaNAS.Shared.Crypto.V8;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CistaNAS.Mobile.Core.ViewModels;

public sealed partial class V8OwnerVolumesViewModel
{
    public sealed record FileSource(Stream Stream, long Length, string DisplayName, IDisposable? PickerFile = null) : IAsyncDisposable
    {
        public async ValueTask DisposeAsync()
        {
            try { await Stream.DisposeAsync(); }
            finally { PickerFile?.Dispose(); }
        }
    }
    private CistaNasV8SigningIdentityClient.OwnerFileSaveDraft? _fileDraft;
    private NormalPendingStream? _normalStream;
    private sealed class NormalPendingStream(CistaNasV8SigningIdentityClient.NormalOwnerStreamDraft draft, FileSource source) : IDisposable
    {
        private FileSource? _source = source;
        internal CistaNasV8SigningIdentityClient.NormalOwnerStreamDraft Draft { get; } = draft;
        internal FileSource? TakeSource() => Interlocked.Exchange(ref _source, null);
        public void Dispose()
        {
            Draft.Dispose();
            if (TakeSource() is { } unused)
            {
                try { unused.Stream.Dispose(); }
                finally { unused.PickerFile?.Dispose(); }
            }
        }
    }
    private ExistingFileChoice? _replacement;
    public sealed record ExistingFileChoice(string Path, V8PinnedReadScope Scope, long CatalogRevision)
    {
        public override string ToString() => $"{Path}（世代 {Scope.ContentGeneration}）";
    }

    public ObservableCollection<ExistingFileChoice> ExistingFiles { get; } = [];
    [ObservableProperty] private bool _hasExistingFiles;
    [ObservableProperty] private ExistingFileChoice? _selectedExistingFile;

    private void ClearExistingFiles()
    {
        ClearOwnerPreview();
        SelectedExistingFile = null;
        ExistingFiles.Clear();
        HasExistingFiles = false;
        SelectedNamespaceEntry = null;
        NamespaceEntries.Clear();
    }

    private bool _admittedFile;
    private int _nextFileChunk;
    private bool _commitAttempted;
    [ObservableProperty] private string _fileSigningPassword = "";
    public bool CanPrepareFile => !HasFileDraft && !HasNamespaceDraft;
    public bool CanPrepareFileInFolder => IsNormalWriter && CanPrepareFile && SelectedNamespaceEntry is { FileScope: null };
    [ObservableProperty] private string _filePassword = "";
    [ObservableProperty] private string _filePrepared = "";
    [ObservableProperty] private string _fileStatus = "";
    [ObservableProperty, NotifyPropertyChangedFor(nameof(CanPrepareFile)), NotifyPropertyChangedFor(nameof(CanPrepareFileInFolder))] private bool _hasFileDraft;


    private async Task<V8VerifiedNamespace?> ReadExistingNamesAsync(V8EnrollmentSession scope,
        V8OwnerVolumesSession owner, V8OwnOwnerVolume volume, byte[] password, CancellationToken stop,
        long minimumCatalogRevision = 0)
    {
        if (_identity?.Enrollment?.Card is not { } card) return null;
        byte[] group = await Task.Run(() =>
        {
            using var key = V8OwnerPasswordBootstrap.Open(volume.Scope, volume.PasswordWrap, password);
            return key.Borrow().ToArray();
        }, stop);
        try
        {
            return await scope.Client.ListVerifiedOwnerNamespaceAsync(owner, card, volume.Scope.VolumeId,
                volume.Scope.KeyEpoch, group, scope.Cancellation, minimumCatalogRevision, ct: stop);
        }
        finally { CryptographicOperations.ZeroMemory(group); }
    }

    [RelayCommand]
    private Task ListExistingFilesAsync(CancellationToken ct) => Operate(ct, async (scope, op, stop) =>
    {
        if (_owner is not { } owner || SelectedId is not { } volumeId || !CanPrepareFile) return;
        ClearExistingFiles();
        byte[] password = [];
        string entered = FilePassword;
        op.Commit(() => { scope.EnsureCurrent(); FilePassword = FileSigningPassword = ""; });
        try
        {
            password = Utf8.GetBytes(entered);
            entered = "";
            if (password.Length == 0)
            { op.Commit(() => FileStatus = "ボリュームパスワードを入力してください。"); return; }
            var volume = await scope.Client.ReadOwnOwnerVolumeAsync(owner, volumeId, stop);
            var names = volume is null ? null : await ReadExistingNamesAsync(scope, owner, volume, password, stop);
            op.Commit(() =>
            {
                scope.EnsureCurrent();
                if (SelectedId != volumeId) return;
                foreach (var entry in names?.Entries ?? [])
                    if (entry is { FileScope: { } file, VerifiedMetadata: not null })
                        ExistingFiles.Add(new(entry.RelativePath, file, names!.CatalogRevision));
                if (IsNormalWriter && names is not null)
                    foreach (var entry in names.Entries)
                        if (entry.AuthenticatedName?.Mutation is { } mutation)
                            NamespaceEntries.Add(new(entry.RelativePath, mutation.NodeId, mutation.NodeRevision, entry.FileScope, names.CatalogRevision));
                HasExistingFiles = ExistingFiles.Count > 0;
                FileStatus = HasExistingFiles ? (IsReadOnly ? "ファイルを選んで閲覧してください。" : "ファイルを選んで閲覧するか、置換を準備してください。")
                    : "照合できるファイルはありません。";
            });
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or InvalidDataException or ArgumentException
            or InvalidOperationException or CryptographicException or OperationCanceledException)
        { if (!stop.IsCancellationRequested) op.Commit(() => FileStatus = "一覧を照合できませんでした。"); }
        finally { CryptographicOperations.ZeroMemory(password); }
    });

    public Task PrepareFileAsync(Func<CancellationToken, Task<FileSource?>> pick, CancellationToken ct = default)
        => PrepareFileCoreAsync(pick, null, ct);

    public Task PrepareFileInFolderAsync(Func<CancellationToken, Task<FileSource?>> pick, CancellationToken ct = default)
        => CanPrepareFileInFolder && SelectedNamespaceEntry is { FileScope: null } folder
            ? PrepareFileCoreAsync(pick, null, ct, folder) : Task.CompletedTask;

    public Task PrepareReplacementAsync(Func<CancellationToken, Task<FileSource?>> pick, CancellationToken ct = default)
        => SelectedExistingFile is { } target ? PrepareFileCoreAsync(pick, target, ct) : Task.CompletedTask;

    private Task PrepareFileCoreAsync(Func<CancellationToken, Task<FileSource?>> pick, ExistingFileChoice? target, CancellationToken ct, NamespaceChoice? folder = null)
        => Operate(ct, async (scope, op, stop) =>
        {
            if (IsReadOnly || _owner is not { } owner || SelectedId is not { } volumeId || !CanPrepareFile
                || (target is not null && (target.Scope.File.VolumeId != volumeId || SelectedExistingFile != target))
                || (folder is not null && (!IsNormalWriter || SelectedNamespaceEntry != folder))) return;
            ClearOwnerPreview();
            byte[] secret = [], signing = [];
            try
            {
                string entered = FilePassword, communication = FileSigningPassword;
                op.Commit(() => { scope.EnsureCurrent(); FilePassword = FileSigningPassword = ""; FileStatus = ""; });
                secret = Utf8.GetBytes(entered);
                signing = Utf8.GetBytes(communication);
                entered = communication = "";
                if (secret.Length == 0 || signing.Length == 0)
                {
                    op.Commit(() => FileStatus = "ボリュームと署名用のパスワードを入力してください。");
                    return;
                }
                bool normalStreaming = scope.Client.IsVerifiedNormalWriterSession || scope.Client.IsVerifiedNormalLocalWriterSession;
                if (!normalStreaming && !(target is null ? await scope.Client.IsNamedOwnerRootSaveAvailableAsync(owner, stop)
                    : await scope.Client.IsSignedOwnerFileSaveAvailableAsync(owner, stop)))
                {
                    op.Commit(() => FileStatus = "この接続先ではV8ファイル保存を利用できません。");
                    return;
                }
                var volume = await scope.Client.ReadOwnOwnerVolumeAsync(owner, volumeId, stop)
                    ?? throw new InvalidOperationException();
                if (normalStreaming)
                {
                    await PrepareNormalStreamAsync(scope, op, stop, owner, volume, target, pick, secret, signing, folder);
                    return;
                }
                if (target is not null)
                {
                    var names = await ReadExistingNamesAsync(scope, owner, volume, secret, stop, target.CatalogRevision);
                    if (names?.Entries.Any(e => e.FileScope == target.Scope && e.VerifiedMetadata is not null
                        && string.Equals(e.RelativePath, target.Path, StringComparison.Ordinal)) != true)
                    {
                        op.Commit(() => { ClearExistingFiles(); FileStatus = "選択したファイルが変更されました。一覧を再取得してください。"; });
                        return;
                    }
                }
                var source = await pick(stop);
                if (source is null)
                {
                    op.Commit(() => FileStatus = "ファイル選択を取り消しました。");
                    return;
                }
                await using var ownedSource = source;
                var stream = ownedSource.Stream;
                stop.ThrowIfCancellationRequested();

                var draft = await Task.Run(async () =>
                {
                    if (target is null)
                        return await scope.Client.PrepareNamedOwnerRootFileAsync(owner, volume,
                            source.DisplayName, stream, source.Length, secret, signing, stop);
                    var frozen = await scope.Client.PrepareOwnerFileFromStreamAsync(owner, volume, target.Scope.File,
                        Guid.NewGuid(), target.Scope.ContentGeneration, stream, source.Length, secret, stop, stop);
                    return scope.Client.SignPreparedOwnerFileSave(owner, frozen, signing, stop);
                }, stop);
                op.Commit(() =>
                {
                    scope.EnsureCurrent();
                    if (SelectedId != volumeId) return;
                    _fileDraft = draft;
                    _replacement = target;
                    HasFileDraft = true;
                    FilePrepared = $"未送信: {source.DisplayName}（{source.Length:N0} バイト）\n保存先ルート: {volumeId:D}、ファイル ID {draft.File.FileId:D}";
                    if (target is not null)
                        FilePrepared = $"未送信: {target.Path}（世代 {target.Scope.ContentGeneration}）の内容を置換\n入力: {source.DisplayName}（{source.Length:N0} バイト）\n保存先の名前は変わりません。";
                    FileStatus = "保存先を確認してから送信してください。";
                });
            }
            catch (Exception ex) when (ex is ArgumentException or IOException or InvalidDataException or CryptographicException
                or HttpRequestException or NotSupportedException or InvalidOperationException)
            {
                if (!stop.IsCancellationRequested)
                    op.Commit(() => FileStatus = ex is V8InitialCapacityException capacity
                        ? capacity.UserMessage
                        : "準備できませんでした。接続先、パスワード、ファイル名とサイズを確認してください。");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(secret);
                CryptographicOperations.ZeroMemory(signing);
            }
        });

    private async Task PrepareNormalStreamAsync(V8EnrollmentSession scope, ClientSessionOperation op,
        CancellationToken stop, V8OwnerVolumesSession owner, V8OwnOwnerVolume volume, ExistingFileChoice? existing,
        Func<CancellationToken, Task<FileSource?>> pick, byte[] volumePassword, byte[] communication, NamespaceChoice? folder)
    {
        if (_identity?.Enrollment?.Card is not { } card) throw new InvalidOperationException("Missing verified identity.");
        FileSource? source = await pick(stop);
        if (source is null) { op.Commit(() => FileStatus = "ファイル選択を取り消しました。"); return; }
        CistaNasV8SigningIdentityClient.NormalOwnerStreamDraft? draft = null;
        try
        {
            var chosen = source;
            var parent = folder is null ? null : new CistaNasV8SigningIdentityClient.NormalNamespaceSelection(folder.Path,
                folder.NodeId, folder.NodeRevision, folder.FileScope, folder.CatalogRevision);
            draft = await scope.Client.PrepareNormalOwnerStreamAsync(owner, volume, card, chosen.DisplayName, chosen.Length,
                existing?.Path, existing?.Scope, existing?.CatalogRevision ?? folder?.CatalogRevision ?? 0, volumePassword, communication,
                scope.Cancellation, stop, parent);
            var prepared = draft;
            op.Commit(() =>
            {
                scope.EnsureCurrent();
                if (SelectedId != volume.Scope.VolumeId || !CanPrepareFile || stop.IsCancellationRequested) return;
                _normalStream = new(prepared, chosen);
                _replacement = existing;
                HasFileDraft = true;
                FilePrepared = existing is null
                    ? $"未送信: {chosen.DisplayName}（{chosen.Length:N0} バイト）\n保存先: {prepared.DestinationPath}、ボリューム {volume.Scope.VolumeId:D}、ファイル ID {prepared.Target.File.FileId:D}"
                    : $"未送信: {existing.Path}（世代 {existing.Scope.ContentGeneration}）の内容を置換\n入力: {chosen.DisplayName}（{chosen.Length:N0} バイト）\n保存先の名前は変わりません。";
                FileStatus = "保存先を確認してください。確認後に選択ファイルを順次読み込み、暗号化して保存します。";
                source = null;
                draft = null;
            });
        }
        finally
        {
            draft?.Dispose();
            if (source is not null) await source.DisposeAsync();
        }
    }

    private async Task SaveNormalStreamAsync(V8EnrollmentSession scope, ClientSessionOperation op,
        CancellationToken stop, NormalPendingStream pending)
    {
        var target = pending.Draft.Target;
        if (SelectedId != target.File.VolumeId)
        { op.Commit(() => FileStatus = "準備済みの保存先ボリュームを選んでください。"); return; }
        var replacement = _replacement;
        var source = pending.TakeSource();
        try
        {
            op.Commit(() => FileStatus = pending.Draft.CanConfirmFinal ? "同じ確定要求の結果を確認中です。" : "ファイルを暗号化しながら保存中です。");
            var confirmed = await pending.Draft.SaveAsync(source?.Stream, stop);
            if (confirmed != target) throw new InvalidDataException("Wrong confirmed owner file generation.");
            op.Commit(() =>
            {
                scope.EnsureCurrent();
                if (!ReferenceEquals(_normalStream, pending)) return;
                ResetFileSave();
                FileStatus = replacement is null
                    ? $"ファイル名、内容、共有用署名の保存を確認しました。ファイル ID: {target.File.FileId:D}、世代: {target.ContentGeneration}"
                    : $"名前を変えずに置換しました。{replacement.Path}、世代: {target.ContentGeneration}";
            });
        }
        catch (Exception ex) when (ex is IOException or HttpRequestException or OperationCanceledException
            or CryptographicException or InvalidDataException or InvalidOperationException or ArgumentException or NotSupportedException)
        {
            if (stop.IsCancellationRequested) return;
            op.Commit(() =>
            {
                scope.EnsureCurrent();
                if (!ReferenceEquals(_normalStream, pending)) return;
                if (ex is HttpRequestException { StatusCode: HttpStatusCode.Conflict })
                {
                    ResetFileSave();
                    FileStatus = "保存先または世代が変更されたため保存できませんでした。一覧を再取得してください。";
                }
                else if (ex is V8InitialCapacityException capacity)
                {
                    ResetFileSave();
                    FileStatus = capacity.UserMessage;
                }
                else if (ex is V8SparseForwardChangeBudgetException)
                {
                    ResetFileSave();
                    FileStatus = "変更量が一時RAM上限（4MiB）またはサーバーの差分上限を超えました。保存予約を開始しておらず、元のファイルは変更されていません。マウント先での範囲編集、または別名保存を選べます。";
                }
                else if (pending.Draft.CanConfirmFinal)
                    FileStatus = "保存結果を確認できません。同じ確定要求だけを再確認できます。ファイルは再送しません。";
                else
                {
                    ResetFileSave();
                    FileStatus = "保存を確定する前に中断しました。確保済みの予約枠は保持されます。一覧を再取得し、接続・容量を確認してください。";
                }
            });
        }
        finally { if (source is not null) await source.DisposeAsync(); }
    }

    [RelayCommand]
    private Task SaveFileAsync(CancellationToken ct) => Operate(ct, async (scope, op, stop) =>
    {
        if (_owner is not { } owner) return;
        if (_normalStream is { } stream) { await SaveNormalStreamAsync(scope, op, stop, stream); return; }
        if (_fileDraft is not { } draft) return;
        var replacement = _replacement;
        if (!draft.IsAtomicSigned || (replacement is null ? !draft.IsNamed : draft.IsNamed
            || draft.File != replacement.Scope.File || draft.ExpectedGeneration != replacement.Scope.ContentGeneration)) return;
        if (replacement is not null && SelectedId != draft.File.VolumeId)
        { op.Commit(() => FileStatus = "準備済みの置換先ボリュームを選んでください。"); return; }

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
                FileStatus = replacement is null
                    ? $"ファイル名、内容、共有用署名の保存を確認しました。ファイル ID: {draft.File.FileId:D}、世代: {receipt.Generation}"
                    : $"名前を変えずに置換しました。{replacement.Path}、世代: {receipt.Generation}";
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
                if (replacement is not null && code == HttpStatusCode.Conflict)
                {
                    ResetFileSave();
                    FileStatus = "置換先が変更されたため保存しませんでした。一覧を再取得してください。";
                }
                else if (!_commitAttempted && (ex is InvalidOperationException or ArgumentException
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
        var pending = Interlocked.Exchange(ref _normalStream, null);
        if (pending is not null)
        {
            try { pending.Dispose(); }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException) { }
        }
        _fileDraft = null;
        _replacement = null;
        ClearExistingFiles();
        _admittedFile = false;
        _nextFileChunk = 0;
        _commitAttempted = false;
        HasFileDraft = false;
        FilePrepared = "";
    }
}
