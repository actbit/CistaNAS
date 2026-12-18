using System.Collections.Concurrent;
using System.Security.Cryptography;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto;

namespace CistaNAS.FileSystem;

/// <summary>共通E2EE層のファイルハンドル。チャンク単位のRMWと原子的なFinalizeを担当する。</summary>
public sealed class E2eeFileHandle : IAsyncDisposable, IDisposable
{
    private static readonly LocalRangeLockTable RangeLocks = new();
    private readonly E2eeFileSystem _fs;
    private readonly string _path;
    private readonly string _name;
    private readonly string? _parentDirectoryId;
    private readonly bool _writable;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly Dictionary<int, byte[]> _dirtyChunks = new();
    private readonly object _leaseSync = new();
    private byte[]? _fileKey;
    private byte[]? _fileSalt;
    private E2eeFileEntry? _entry;
    private string? _leaseToken;
    private Timer? _leaseTimer;
    private long _length;
    private long _initialLength;
    private int _initialChunkCount;
    private int _keyEpoch;
    private int _retainedChunkCount;
    private bool _closed;
    private bool _commitUnconfirmed;
    private PendingSave? _pendingSave;
    private bool _saveConflict;
    private Guid? _openedSaveEpoch;
    private sealed record PendingSave(Guid Id, string FileId, string Lease, long Length, int Count,
        long ExpectedGeneration, long? ExpectedRevision, Guid? AuthorityEpoch);

    internal E2eeFileHandle(E2eeFileSystem fs, string path, string name, string? parentDirectoryId,
        E2eeFileEntry? entry, bool writable, bool truncateAtOpen)
    {
        _fs = fs;
        _path = path;
        _name = name;
        _parentDirectoryId = parentDirectoryId;
        _entry = entry?.CopyForHandle();
        _writable = writable;
        _openedSaveEpoch = fs.Api.GetSaveAuthorityEpoch(fs.VolumeNameValue);
        _length = entry is null ? 0 : E2eeCrypto.ComputePlainSize(entry.EncryptedLength, entry.ChunkCount);
        _initialLength = _length;
        _initialChunkCount = entry?.ChunkCount ?? 0;
        _retainedChunkCount = truncateAtOpen ? 0 : _initialChunkCount;
        _keyEpoch = entry?.KeyEpoch ?? (fs.Keys.IsV2 ? fs.Keys.CurrentEpoch : 0);
        HandleId = Guid.NewGuid();
    }

    public Guid HandleId { get; }
    public string Path => _path;
    public string Name => _name;
    public string? FileId => _entry?.FileId;
    /// <summary>読み取りハンドルが開いた時点の確定ファイル内容の世代。</summary>
    public long ContentGeneration => _entry?.ContentGeneration ?? 0;
    public int KeyEpoch => _keyEpoch;
    public long Length => Interlocked.Read(ref _length);
    public bool CanWrite => _writable;

    /// <summary>
    /// 現在の書き込みリース。既存の書き込みハンドルからrenameする場合にだけ、
    /// ファイルシステム層が同じリースを再利用する。
    /// </summary>
    internal string? WriteLeaseToken
    {
        get
        {
            lock (_leaseSync) return _leaseToken;
        }
    }

    internal E2eeFileSystemEntry GetReadSnapshot()
    {
        // Read-only handles keep the cloned catalog entry for their entire lifetime.
        // Do not resolve the current path here: it may now refer to a different file.
        var entry = !_writable ? _entry : null;
        if (entry is null)
            throw new InvalidOperationException("A read-only file snapshot is required.");
        return new E2eeFileSystemEntry(_name, _path, entry.FileId, false, Length,
            entry.CreatedAt, entry.ModifiedAt);
    }

    internal E2eeFileSystemEntry GetHandleStat()
    {
        if (!_writable)
            return GetReadSnapshot();
        // Pending state is only available to the caller that already has the
        // handle; it must never become a path lookup or catalog entry before commit.
        var entry = _entry;
        return new E2eeFileSystemEntry(_name, _path, entry?.FileId ?? string.Empty, false, Length,
            entry?.CreatedAt ?? DateTimeOffset.MinValue, entry?.ModifiedAt ?? DateTimeOffset.MinValue);
    }

    internal void MarkTruncatedAtOpen()
    {
        if (!_writable) throw new UnauthorizedAccessException("書き込み権限がありません。");
        _retainedChunkCount = 0;
        Interlocked.Exchange(ref _length, 0);
    }

    internal async Task AcquireLeaseAsync(CancellationToken ct)
    {
        if (_entry is null) return;
        string token = await _fs.Api.AcquireWriteLeaseAsync(_fs.VolumeNameValue, _entry.FileId);
        ReplaceLease(token);
        // Another writer may have committed between path lookup and lease acquisition.
        var current = await _fs.GetCatalogAsync(force: true, ct);
        if (!current.Entries.TryGetValue(_path, out var file) || file.IsDirectory || file.Id != _entry.FileId)
            throw new IOException("書き込み開始前にファイルが変更されました。");
        _entry = current.FilesById[file.Id].CopyForHandle();
        _length = _initialLength = file.Length;
        _initialChunkCount = _retainedChunkCount = _entry.ChunkCount;
        _keyEpoch = _entry.KeyEpoch;
    }

    private void RenewLease()
    {
        string? token;
        string? fileId;
        lock (_leaseSync)
        {
            token = _leaseToken;
            fileId = _entry?.FileId;
        }
        if (token is null || fileId is null || _closed) return;
        _ = RenewLeaseAsync(fileId, token);
    }

    private async Task RenewLeaseAsync(string fileId, string token)
    {
        try { await _fs.Api.RenewWriteLeaseAsync(_fs.VolumeNameValue, fileId, token); }
        catch
        {
            // Never silently obtain a new lease for buffered changes. The server
            // validates the original token on the next upload and finalize.
        }
    }

    public async ValueTask<int> ReadAsync(Memory<byte> buffer, long offset, CancellationToken ct = default)
    {
        if (offset < 0) throw new ArgumentOutOfRangeException(nameof(offset));
        await _gate.WaitAsync(ct);
        byte[]? authenticatedFirstChunk = null;
        try
        {
            ThrowIfClosed();
            if (buffer.Length == 0 || offset >= _length) return 0;
            // Reuse chunk zero only within this read of a committed generation.
            // Later reads still validate cached plaintext with the server.
            bool readsFirstChunk = offset < _fs.ChunkSizeValue && _entry is { ContentGeneration: > 0 }
                && _retainedChunkCount > 0 && !_dirtyChunks.ContainsKey(0);
            authenticatedFirstChunk = await EnsureCryptoAsync(ct, readsFirstChunk);
            int copied = 0;
            while (copied < buffer.Length && offset + copied < _length)
            {
                long absolute = offset + copied;
                int chunkIndex = checked((int)(absolute / _fs.ChunkSizeValue));
                int chunkOffset = (int)(absolute % _fs.ChunkSizeValue);
                int segmentLength = Math.Min(buffer.Length - copied,
                    checked((int)Math.Min(_fs.ChunkSizeValue - chunkOffset, _length - absolute)));
                Memory<byte> destination = buffer.Slice(copied, segmentLength);
                if (_dirtyChunks.TryGetValue(chunkIndex, out var dirty))
                    E2eeFileSystem.CopyChunkSlice(dirty, chunkOffset, destination.Span);
                else if (chunkIndex == 0 && authenticatedFirstChunk is not null)
                {
                    ct.ThrowIfCancellationRequested();
                    E2eeFileSystem.CopyChunkSlice(authenticatedFirstChunk, chunkOffset, destination.Span);
                }
                else if (_entry is not null && chunkIndex < _retainedChunkCount)
                    await _fs.ReadPlainChunkSliceAsync(this, chunkIndex, chunkOffset, destination, _fileKey!, _fileSalt!, ct);
                else
                    destination.Span.Clear(); // Sparse gaps are defined as zeroes.
                copied += segmentLength;
            }
            return copied;
        }
        finally
        {
            if (authenticatedFirstChunk is not null) CryptographicOperations.ZeroMemory(authenticatedFirstChunk);
            _gate.Release();
        }
    }

    public async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, long offset, CancellationToken ct = default)
    {
        if (!_writable) throw new UnauthorizedAccessException("書き込み権限がありません。");
        if (offset < 0) throw new ArgumentOutOfRangeException(nameof(offset));
        await _gate.WaitAsync(ct);
        try
        {
            ThrowIfClosed();
            if (buffer.Length == 0) return;
            await ReconcilePendingSaveAsync();
            await EnsureCryptoAsync(ct);
            int sourceOffset = 0;
            while (sourceOffset < buffer.Length)
            {
                long absolute = checked(offset + sourceOffset);
                int chunkIndex = checked((int)(absolute / _fs.ChunkSizeValue));
                int chunkOffset = (int)(absolute % _fs.ChunkSizeValue);
                int count = Math.Min(buffer.Length - sourceOffset, _fs.ChunkSizeValue - chunkOffset);
                byte[] chunk = await GetMutableChunkAsync(chunkIndex, ct);
                int needed = chunkOffset + count;
                if (needed > chunk.Length)
                {
                    byte[] expanded = new byte[needed];
                    Buffer.BlockCopy(chunk, 0, expanded, 0, chunk.Length);
                    CryptographicOperations.ZeroMemory(chunk);
                    _dirtyChunks[chunkIndex] = chunk = expanded;
                }
                buffer.Slice(sourceOffset, count).CopyTo(chunk.AsMemory(chunkOffset, count));
                sourceOffset += count;
            }
            Interlocked.Exchange(ref _length, Math.Max(_length, checked(offset + buffer.Length)));
        }
        finally { _gate.Release(); }
    }

    public async ValueTask SetLengthAsync(long length, CancellationToken ct = default)
    {
        if (!_writable) throw new UnauthorizedAccessException("書き込み権限がありません。");
        if (length < 0) throw new ArgumentOutOfRangeException(nameof(length));
        await _gate.WaitAsync(ct);
        try
        {
            ThrowIfClosed();
            await ReconcilePendingSaveAsync();
            await EnsureCryptoAsync(ct);
            long oldLength = _length;
            if (oldLength == length) return;
            int targetCount = E2eeCrypto.ComputeChunkCount(length, _fs.ChunkSizeValue);
            if (length == 0)
            {
                ReplaceDirtyChunk(0, []);
            }
            else
            {
                int last = targetCount - 1;
                int desired = checked((int)(length - (long)last * _fs.ChunkSizeValue));
                byte[] chunk = await GetMutableChunkAsync(last, ct);
                if (chunk.Length != desired)
                    ReplaceDirtyChunk(last, ResizeChunk(chunk, desired));
            }
            foreach (int index in _dirtyChunks.Keys.Where(i => i >= targetCount).ToArray())
            {
                CryptographicOperations.ZeroMemory(_dirtyChunks[index]);
                _dirtyChunks.Remove(index);
            }

            _retainedChunkCount = Math.Min(_retainedChunkCount, length == 0 ? 0 : targetCount);
            Interlocked.Exchange(ref _length, length);
        }
        finally { _gate.Release(); }
    }

    private bool _dokanFlushFailed;

    public Task FlushAsync(CancellationToken ct = default) => FlushAsync(false, ct);

    internal Task FlushForDokanAsync() => FlushAsync(true, default);

    private async Task FlushAsync(bool forDokan, CancellationToken ct)
    {
        if (!_writable) return;
        await _gate.WaitAsync(ct);
        try
        {
            ThrowIfClosed();
            // Cleanup cannot report save status. Do not let it retry an explicit
            // Dokan Flush that failed. A later explicit Flush can still retry.
            if (forDokan) _dokanFlushFailed = true;
            await FlushUnderGateAsync(ct);
            if (forDokan) _dokanFlushFailed = false;
        }
        finally { _gate.Release(); }
    }

    private async Task FlushUnderGateAsync(CancellationToken ct)
    {
        if (await ReconcilePendingSaveAsync()) return;
        await EnsureCryptoAsync(ct);
        if (_entry is null) await PersistNewAsync(ct);
        else await PersistExistingAsync(ct);
    }

    internal async Task<IE2eeFileLock> AcquireRangeLockAsync(long offset, long length, bool exclusive,
        CancellationToken ct)
    {
        string id = FileId ?? _path;
        return await RangeLocks.AcquireAsync(id, offset, length, exclusive, ct);
    }

    private async Task<byte[]?> EnsureCryptoAsync(CancellationToken ct, bool returnFirstChunk = false)
    {
        if (_fileKey is not null && _fileSalt is not null) return null;
        if (_entry is null)
        {
            _fileSalt = E2eeCrypto.GenerateFileSalt();
            _fileKey = _fs.Keys.IsV2 ? E2eeV2.GenerateFileKey() : _fs.Keys.DeriveFileKey(_fileSalt);
            _keyEpoch = _fs.Keys.IsV2 ? _fs.Keys.CurrentEpoch : 0;
            return null;
        }

        if (_entry.ChunkCount <= 0)
            throw new E2eeIntegrityException("ファイルのチャンク数が不正です。");
        var (encrypted, revision, chunkEpoch) = await _fs.DownloadChunkAsync(_entry.FileId, 0, ct,
            contentGeneration: _entry.ContentGeneration);
        try
        {
            if (encrypted.Length < E2eeCrypto.SaltSize + E2eeCrypto.ChunkOverhead)
                throw new E2eeIntegrityException("先頭チャンクが短すぎます。");
            var (hash, _) = await _fs.GetChunkHashAsync(_entry.FileId, 0, ct, _entry.ContentGeneration);
            if (hash is null || !string.Equals(Convert.ToHexString(SHA256.HashData(encrypted)), hash, StringComparison.OrdinalIgnoreCase))
                throw new E2eeIntegrityException("先頭チャンクのハッシュ検証に失敗しました。");
            _fileSalt = encrypted.AsSpan(0, E2eeCrypto.SaltSize).ToArray();
            _keyEpoch = _entry.KeyEpoch;
            _fileKey = _entry.KeyEpoch >= 1 ? _fs.Keys.UnwrapFileKey(_entry) : _fs.Keys.DeriveFileKey(_fileSalt);
            byte[] first = _fs.Keys.DecryptChunk(encrypted, _fileKey, _entry.FileId, 0, revision,
                chunkEpoch > 0 ? chunkEpoch : _keyEpoch, _fileSalt);
            try
            {
                _fs.ChunkCache.Put(_entry.FileId, 0, first, hash);
                if (!returnFirstChunk) return null;
                byte[] result = first;
                first = [];
                return result;
            }
            finally { CryptographicOperations.ZeroMemory(first); }
        }
        catch
        {
            // A retry must authenticate chunk zero again before using the derived key.
            if (_fileKey is not null) CryptographicOperations.ZeroMemory(_fileKey);
            if (_fileSalt is not null) CryptographicOperations.ZeroMemory(_fileSalt);
            _fileKey = _fileSalt = null;
            throw;
        }
        finally { CryptographicOperations.ZeroMemory(encrypted); }
    }

    private async Task<byte[]> GetMutableChunkAsync(int index, CancellationToken ct)
    {
        if (_dirtyChunks.TryGetValue(index, out var dirty)) return dirty;
        byte[] chunk;
        if (_entry is not null && index < _retainedChunkCount)
            chunk = await _fs.LoadPlainChunkAsync(this, index, _fileKey!, _fileSalt!, ct);
        else
            chunk = [];
        _dirtyChunks[index] = chunk;
        return chunk;
    }

    private async Task EnsureTargetChunksAsync(int targetCount, CancellationToken ct)
    {
        long targetLength = _length;
        for (int index = 0; index < targetCount; index++)
        {
            int desired = checked((int)Math.Min(_fs.ChunkSizeValue, targetLength - (long)index * _fs.ChunkSizeValue));
            if (!_dirtyChunks.TryGetValue(index, out var chunk))
            {
                bool newChunk = _entry is null || index >= _retainedChunkCount;
                bool lengthChanged = _entry is not null && desired != Math.Min(_fs.ChunkSizeValue, Math.Max(0, _initialLength - (long)index * _fs.ChunkSizeValue));
                if (newChunk || lengthChanged)
                    chunk = await GetMutableChunkAsync(index, ct);
                else
                    continue;
            }
            if (chunk.Length != desired)
                ReplaceDirtyChunk(index, ResizeChunk(chunk, desired));
        }
    }

    private async Task PersistNewAsync(CancellationToken ct)
    {
        if (_commitUnconfirmed)
            throw new IOException("前回の保存結果を確認できないため、重複作成を中止しました。再読み込みしてください。");
        await _fs.CheckNewPathAsync(_path, _parentDirectoryId, ct);
        int chunkCount = E2eeCrypto.ComputeChunkCount(_length, _fs.ChunkSizeValue);
        long encryptedLength = E2eeCrypto.ComputeEncryptedLength(_length, _fs.ChunkSizeValue);
        await EnsureTargetChunksAsync(chunkCount, ct);
        string? fileId = null;
        string? lease = null;
        WrappedAeadKey? wrapped = null;
        string encryptedName = _fs.Keys.EncryptName(_name);
        try
        {
            if (_fs.Keys.IsV2)
            {
                fileId = Guid.NewGuid().ToString("N");
                wrapped = _fs.Keys.WrapFileKey(_fileKey!, fileId, _keyEpoch);
                (fileId, lease) = await _fs.Api.CreateFileAsync(_fs.VolumeNameValue,
                    encryptedName, encryptedLength, chunkCount, _keyEpoch, wrapped, fileId, _parentDirectoryId);
            }
            else
            {
                (fileId, lease) = await _fs.Api.CreateFileAsync(_fs.VolumeNameValue,
                    encryptedName, encryptedLength, chunkCount, 0, null, null, _parentDirectoryId);
            }

            Guid? createSaveEpoch = _fs.Api.GetSaveAuthorityEpoch(_fs.VolumeNameValue);
            for (int index = 0; index < chunkCount; index++)
            {
                byte[] chunk = _dirtyChunks[index];
                byte[] encrypted = _fs.Keys.EncryptChunk(chunk, _fileKey!, fileId, index, 0, _keyEpoch, _fileSalt!, index == 0);
                try { await _fs.UploadChunkAsync(fileId, index, encrypted, lease!, false, _keyEpoch); }
                finally { CryptographicOperations.ZeroMemory(encrypted); }
            }
            // Names are randomized ciphertext. Compare decrypted names locally,
            // then condition publication on the exact catalog snapshot.
            long revision = await _fs.CheckNewPathAsync(_path, _parentDirectoryId, ct);
            _commitUnconfirmed = true;
            long? generation;
            try
            {
                generation = await _fs.Api.FinalizeNewFileAsync(_fs.VolumeNameValue, fileId, encryptedLength, lease!, chunkCount, revision,
                    _fs.Api.SupportsSaveReceipts(_fs.VolumeNameValue) ? Guid.NewGuid() : null, createSaveEpoch);
            }
            catch (HttpRequestException ex) when (ex.StatusCode == System.Net.HttpStatusCode.Conflict)
            {
                _commitUnconfirmed = false;
                throw;
            }
            _commitUnconfirmed = false;
            _openedSaveEpoch = createSaveEpoch;
            _entry = new E2eeFileEntry
            {
                FileId = fileId,
                EncryptedName = encryptedName,
                ParentDirectoryId = _parentDirectoryId,
                EncryptedLength = encryptedLength,
                ChunkCount = chunkCount,
                ContentGeneration = _fs.Api.IsGroupTransportVolume(_fs.VolumeNameValue)
                    ? checked(revision + 1) : generation ?? 0,
                KeyEpoch = _keyEpoch,
                WrappedFileKey = wrapped,
                CreatedAt = DateTimeOffset.UtcNow,
                ModifiedAt = DateTimeOffset.UtcNow,
            };
            _initialLength = _length;
            _initialChunkCount = _retainedChunkCount = chunkCount;
            ReplaceLease(lease);
            ClearDirtyChunks();
            _fs.InvalidateCatalog();
        }
        catch
        {
            if (fileId is not null && lease is not null)
            {
                if (!_commitUnconfirmed)
                {
                    try { await _fs.Api.AbortUploadAsync(_fs.VolumeNameValue, fileId, lease); }
                    catch { }
                }
                _fs.InvalidateCatalog();
                try { await _fs.Api.ReleaseWriteLeaseAsync(_fs.VolumeNameValue, fileId, lease); }
                catch { }
            }
            throw;
        }
    }

    private async Task PersistExistingAsync(CancellationToken ct)
    {
        string fileId = _entry!.FileId;
        var remote = await _fs.FindRemoteFileAsync(fileId, ct);
        bool usesReceipts = _fs.Api.SupportsSaveReceipts(_fs.VolumeNameValue);
        Guid? currentSaveEpoch = _fs.Api.GetSaveAuthorityEpoch(_fs.VolumeNameValue);
        if (_openedSaveEpoch != currentSaveEpoch)
            throw new IOException("Catalog authority changed after this file was opened. Reopen it before writing.");
        if (usesReceipts && (remote is null || remote.ContentGeneration != _entry.ContentGeneration))
            throw new IOException("The file changed after this handle was opened.");
        if (remote is not null)
        {
            if (_fs.Api.IsGroupTransportVolume(_fs.VolumeNameValue) && remote.ContentGeneration != _entry.ContentGeneration)
                throw new IOException("書き込み対象の確定内容が変更されました。");
            _entry = remote.CopyForHandle();
            if (remote.KeyEpoch >= 1) _keyEpoch = remote.KeyEpoch;
        }
        int chunkCount = E2eeCrypto.ComputeChunkCount(_length, _fs.ChunkSizeValue);
        bool lengthChanged = _length != _initialLength || chunkCount != _initialChunkCount;
        if (!lengthChanged && _dirtyChunks.Count == 0) return;
        await EnsureTargetChunksAsync(chunkCount, ct);
        string lease = RequireLease();

        foreach (int index in _dirtyChunks.Keys.OrderBy(x => x).ToArray())
        {
            if (index >= chunkCount) continue;
            byte[] chunk = _dirtyChunks[index];
            var (hash, revision) = await _fs.Api.GetChunkHashAsync(_fs.VolumeNameValue, fileId, index, lease,
                remote?.ContentGeneration ?? _entry.ContentGeneration);
            int nextRevision = hash is null ? 0 : checked(revision + 1);
            byte[] encrypted = _fs.Keys.EncryptChunk(chunk, _fileKey!, fileId, index, nextRevision,
                _keyEpoch, _fileSalt!, index == 0);
            try { await _fs.UploadChunkAsync(fileId, index, encrypted, lease, true, _keyEpoch, nextRevision); }
            finally { CryptographicOperations.ZeroMemory(encrypted); }
        }

        long encryptedLength = E2eeCrypto.ComputeEncryptedLength(_length, _fs.ChunkSizeValue);
        long? expectedRevision = null;
        long? committedGeneration = null;
        if (_fs.Api.IsGroupTransportVolume(_fs.VolumeNameValue))
        {
            // Our own staged writes advance the catalog. Revalidate the original identity before commit.
            var snapshot = await _fs.GetCatalogAsync(force: true, ct);
            if (remote is null || !snapshot.FilesById.TryGetValue(fileId, out var checkedFile)
                || checkedFile.ContentGeneration != remote.ContentGeneration
                || checkedFile.EncryptedName != remote.EncryptedName
                || checkedFile.ParentDirectoryId != remote.ParentDirectoryId
                || checkedFile.KeyEpoch != remote.KeyEpoch
                || checkedFile.EncryptedLength != remote.EncryptedLength
                || checkedFile.ChunkCount != remote.ChunkCount
                || !checkedFile.ChunkHashes.SequenceEqual(remote.ChunkHashes))
                throw new IOException("書き込み対象が変更されました。");
            expectedRevision = snapshot.Revision;
            committedGeneration = checked(snapshot.Revision + 1);
        }
        if (usesReceipts)
        {
            _pendingSave = new(Guid.NewGuid(), fileId, lease, encryptedLength, chunkCount,
                _entry.ContentGeneration, expectedRevision, currentSaveEpoch);
            await ReconcilePendingSaveAsync();
            return;
        }
        long? generation = await _fs.Api.FinalizeFileAsync(_fs.VolumeNameValue, fileId, encryptedLength, lease, chunkCount, expectedRevision);
        _entry.EncryptedLength = encryptedLength;
        _entry.ChunkCount = chunkCount;
        _entry.ContentGeneration = generation ?? committedGeneration ?? _entry.ContentGeneration;
        _entry.ModifiedAt = DateTimeOffset.UtcNow;
        _initialLength = _length;
        _initialChunkCount = _retainedChunkCount = chunkCount;
        ClearDirtyChunks();
        _fs.InvalidateCatalog();
    }

    // The flush gate serializes this with writes and truncation. A failed response
    // keeps the same operation and all dirty bytes; no subsequent write can alter
    // the retained save before the server confirms it.
    private async Task<bool> ReconcilePendingSaveAsync()
    {
        if (_saveConflict) throw new IOException("The previous save conflicts with the current file. Reopen it before writing.");
        if (_pendingSave is not { } pending) return false;
        long? generation;
        try
        {
            generation = await _fs.Api.FinalizeFileAsync(_fs.VolumeNameValue, pending.FileId, pending.Length,
                pending.Lease, pending.Count, pending.ExpectedRevision, pending.Id, pending.ExpectedGeneration, pending.AuthorityEpoch);
        }
        catch (E2eeSaveAuthorityChangedException)
        {
            _saveConflict = true;
            throw;
        }
        catch (HttpRequestException ex) when (ex.StatusCode == System.Net.HttpStatusCode.Conflict)
        {
            _saveConflict = true;
            throw;
        }
        if (generation is null)
            throw new IOException("The server did not confirm the file generation.");
        _entry!.EncryptedLength = pending.Length;
        _entry.ChunkCount = pending.Count;
        _entry.ContentGeneration = generation.Value;
        _entry.ModifiedAt = DateTimeOffset.UtcNow;
        _initialLength = _length;
        _initialChunkCount = _retainedChunkCount = pending.Count;
        _pendingSave = null;
        ClearDirtyChunks();
        _fs.InvalidateCatalog();
        return true;
    }

    private string RequireLease()
    {
        lock (_leaseSync)
            return _leaseToken ?? throw new IOException("書き込みリースがありません。");
    }

    private void ReplaceLease(string? lease)
    {
        lock (_leaseSync)
        {
            _leaseTimer?.Dispose();
            _leaseToken = lease;
            if (lease is not null)
                _leaseTimer = new Timer(static state => ((E2eeFileHandle)state!).RenewLease(), this,
                    TimeSpan.FromSeconds(30), TimeSpan.FromSeconds(30));
        }
    }

    private void ReplaceDirtyChunk(int index, byte[] replacement)
    {
        if (_dirtyChunks.Remove(index, out var old)) CryptographicOperations.ZeroMemory(old);
        _dirtyChunks[index] = replacement;
    }

    private void ClearDirtyChunks()
    {
        foreach (byte[] chunk in _dirtyChunks.Values) CryptographicOperations.ZeroMemory(chunk);
        _dirtyChunks.Clear();
    }

    private static byte[] ResizeChunk(byte[] chunk, int length)
    {
        byte[] resized = new byte[length];
        Buffer.BlockCopy(chunk, 0, resized, 0, Math.Min(chunk.Length, length));
        return resized;
    }

    private void ThrowIfClosed()
    {
        if (_closed) throw new ObjectDisposedException(nameof(E2eeFileHandle));
    }

    public ValueTask DisposeAsync() => CloseAsync(flush: true);

    internal async ValueTask CloseAsync(bool flush)
    {
        Exception? failure = null;
        // Synchronous Dispose can be called by the viewer UI while a decoder read holds this gate.
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_closed) return;
            if (flush && _writable && !_dokanFlushFailed)
            {
                try { await FlushUnderGateAsync(default).ConfigureAwait(false); }
                catch (Exception ex) { failure = ex; }
            }
            _closed = true;
        }
        // Queued operations must wake up and observe _closed before touching buffers.
        finally { _gate.Release(); }
        _leaseTimer?.Dispose();
        string? token;
        string? fileId;
        lock (_leaseSync)
        {
            token = _leaseToken;
            fileId = _entry?.FileId;
            _leaseToken = null;
        }
        if (token is not null && fileId is not null)
        {
            try { await _fs.Api.ReleaseWriteLeaseAsync(_fs.VolumeNameValue, fileId, token).ConfigureAwait(false); }
            catch { }
        }
        if (_fileKey is not null) CryptographicOperations.ZeroMemory(_fileKey);
        if (_fileSalt is not null) CryptographicOperations.ZeroMemory(_fileSalt);
        ClearDirtyChunks();
        _fileKey = null;
        _fileSalt = null;
        _fs.Unregister(this);
        if (failure is not null) System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(failure).Throw();
    }

    public void Dispose() => DisposeAsync().AsTask().GetAwaiter().GetResult();

    private sealed class LocalRangeLockTable
    {
        private readonly ConcurrentDictionary<string, State> _states = new(StringComparer.Ordinal);

        public async Task<IE2eeFileLock> AcquireAsync(string id, long offset, long length,
            bool exclusive, CancellationToken ct)
        {
            State state = _states.GetOrAdd(id, _ => new State());
            while (true)
            {
                Task waitTask;
                lock (state.Sync)
                {
                    if (!state.Locks.Any(lockInfo => lockInfo.Overlaps(offset, length)
                        && (exclusive || lockInfo.Exclusive)))
                    {
                        var item = new Item(offset, length, exclusive);
                        state.Locks.Add(item);
                        return new Releaser(this, id, state, item);
                    }
                    var waiter = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                    state.Waiters.Add(waiter);
                    waitTask = waiter.Task;
                }
                await waitTask.WaitAsync(ct);
            }
        }

        private void Release(string id, State state, Item item)
        {
            lock (state.Sync)
            {
                state.Locks.Remove(item);
                foreach (var waiter in state.Waiters.ToArray()) waiter.TrySetResult();
                state.Waiters.Clear();
                if (state.Locks.Count == 0 && state.Waiters.Count == 0) _states.TryRemove(id, out _);
            }
        }

        private sealed class State
        {
            public object Sync { get; } = new();
            public List<Item> Locks { get; } = [];
            public List<TaskCompletionSource> Waiters { get; } = [];
        }

        private sealed record Item(long Offset, long Length, bool Exclusive)
        {
            public bool Overlaps(long offset, long length)
                => Offset < checked(offset + length) && offset < checked(Offset + Length);
        }

        private sealed class Releaser(LocalRangeLockTable owner, string id, State state, Item item) : IE2eeFileLock
        {
            private int _released;
            public long Offset => item.Offset;
            public long Length => item.Length;
            public bool Exclusive => item.Exclusive;
            public ValueTask DisposeAsync()
            {
                if (Interlocked.Exchange(ref _released, 1) == 0) owner.Release(id, state, item);
                return ValueTask.CompletedTask;
            }
        }
    }
}
