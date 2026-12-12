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
    private bool _truncatedAtOpen;
    private bool _closed;

    internal E2eeFileHandle(E2eeFileSystem fs, string path, string name, string? parentDirectoryId,
        E2eeFileEntry? entry, bool writable, bool truncateAtOpen)
    {
        _fs = fs;
        _path = path;
        _name = name;
        _parentDirectoryId = parentDirectoryId;
        _entry = entry;
        _writable = writable;
        _truncatedAtOpen = truncateAtOpen;
        _length = entry is null ? 0 : E2eeCrypto.ComputePlainSize(entry.EncryptedLength, entry.ChunkCount);
        _initialLength = _length;
        _initialChunkCount = entry?.ChunkCount ?? 0;
        _keyEpoch = entry?.KeyEpoch ?? (fs.Keys.IsV2 ? fs.Keys.CurrentEpoch : 0);
        HandleId = Guid.NewGuid();
    }

    public Guid HandleId { get; }
    public string Path => _path;
    public string Name => _name;
    public string? FileId => _entry?.FileId;
    public int KeyEpoch => _keyEpoch;
    public long Length => Interlocked.Read(ref _length);
    public bool CanWrite => _writable;

    internal void MarkTruncatedAtOpen()
    {
        if (!_writable) throw new UnauthorizedAccessException("書き込み権限がありません。");
        _truncatedAtOpen = true;
        Interlocked.Exchange(ref _length, 0);
    }

    internal async Task AcquireLeaseAsync(CancellationToken ct)
    {
        if (_entry is null) return;
        string token = await _fs.Api.AcquireWriteLeaseAsync(_fs.VolumeNameValue, _entry.FileId);
        lock (_leaseSync)
        {
            _leaseToken = token;
            _leaseTimer = new Timer(static state => ((E2eeFileHandle)state!).RenewLease(), this,
                TimeSpan.FromSeconds(30), TimeSpan.FromSeconds(30));
        }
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
            // 次のI/Oでサーバーから423を受け、失敗を成功扱いにしない。
            lock (_leaseSync) _leaseToken = null;
        }
    }

    public async ValueTask<int> ReadAsync(Memory<byte> buffer, long offset, CancellationToken ct = default)
    {
        if (offset < 0) throw new ArgumentOutOfRangeException(nameof(offset));
        await _gate.WaitAsync(ct);
        try
        {
            ThrowIfClosed();
            if (buffer.Length == 0 || offset >= _length) return 0;
            await EnsureCryptoAsync(ct);
            int copied = 0;
            while (copied < buffer.Length && offset + copied < _length)
            {
                long absolute = offset + copied;
                int chunkIndex = checked((int)(absolute / _fs.ChunkSizeValue));
                int chunkOffset = (int)(absolute % _fs.ChunkSizeValue);
                byte[]? temporary = null;
                byte[] chunk;
                if (_dirtyChunks.TryGetValue(chunkIndex, out var dirty)) chunk = dirty;
                else if (_entry is not null && chunkIndex < _initialChunkCount)
                {
                    chunk = temporary = await _fs.LoadPlainChunkAsync(this, chunkIndex, _fileKey!, _fileSalt!, ct);
                }
                else
                {
                    // Sparse gaps (for example, a write after SetLength) are defined as zeroes.
                    int gapAvailable = Math.Min(buffer.Length - copied,
                        checked((int)Math.Min(_fs.ChunkSizeValue - chunkOffset, _length - absolute)));
                    buffer.Span.Slice(copied, gapAvailable).Clear();
                    copied += gapAvailable;
                    continue;
                }

                int segmentLength = Math.Min(buffer.Length - copied,
                    checked((int)Math.Min(_fs.ChunkSizeValue - chunkOffset, _length - absolute)));
                int available = chunkOffset < chunk.Length
                    ? Math.Min(segmentLength, chunk.Length - chunkOffset)
                    : 0;
                if (available > 0)
                {
                    chunk.AsMemory(chunkOffset, available).CopyTo(buffer[copied..]);
                }
                if (available < segmentLength)
                    buffer.Span.Slice(copied + available, segmentLength - available).Clear();
                copied += segmentLength;
                if (temporary is not null) CryptographicOperations.ZeroMemory(temporary);
            }
            return copied;
        }
        finally { _gate.Release(); }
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
            await EnsureCryptoAsync(ct);
            long oldLength = _length;
            if (oldLength == length) return;
            Interlocked.Exchange(ref _length, length);
            int targetCount = E2eeCrypto.ComputeChunkCount(length, _fs.ChunkSizeValue);
            foreach (int index in _dirtyChunks.Keys.Where(i => i >= targetCount).ToArray())
            {
                CryptographicOperations.ZeroMemory(_dirtyChunks[index]);
                _dirtyChunks.Remove(index);
            }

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
            if (length < oldLength) _truncatedAtOpen = true;
        }
        finally { _gate.Release(); }
    }

    public async Task FlushAsync(CancellationToken ct = default)
    {
        if (!_writable) return;
        await _gate.WaitAsync(ct);
        try
        {
            ThrowIfClosed();
            await EnsureCryptoAsync(ct);
            if (_entry is null) await PersistNewAsync(ct);
            else await PersistExistingAsync(ct);
        }
        finally { _gate.Release(); }
    }

    internal async Task<IE2eeFileLock> AcquireRangeLockAsync(long offset, long length, bool exclusive,
        CancellationToken ct)
    {
        string id = FileId ?? _path;
        return await RangeLocks.AcquireAsync(id, offset, length, exclusive, ct);
    }

    private async Task EnsureCryptoAsync(CancellationToken ct)
    {
        if (_fileKey is not null && _fileSalt is not null) return;
        if (_entry is null)
        {
            _fileSalt = E2eeCrypto.GenerateFileSalt();
            _fileKey = _fs.Keys.IsV2 ? E2eeV2.GenerateFileKey() : _fs.Keys.DeriveFileKey(_fileSalt);
            _keyEpoch = _fs.Keys.IsV2 ? _fs.Keys.CurrentEpoch : 0;
            return;
        }

        if (_entry.ChunkCount <= 0)
            throw new E2eeIntegrityException("ファイルのチャンク数が不正です。");
        var (encrypted, revision, chunkEpoch) = await _fs.Api.DownloadChunkAsync(_fs.VolumeNameValue, _entry.FileId, 0, ct);
        if (encrypted.Length < E2eeCrypto.SaltSize + E2eeCrypto.ChunkOverhead)
            throw new E2eeIntegrityException("先頭チャンクが短すぎます。");
        var (hash, _) = await _fs.GetChunkHashAsync(_entry.FileId, 0, ct);
        if (hash is null || !string.Equals(Convert.ToHexString(SHA256.HashData(encrypted)), hash, StringComparison.OrdinalIgnoreCase))
            throw new E2eeIntegrityException("先頭チャンクのハッシュ検証に失敗しました。");
        _fileSalt = encrypted.AsSpan(0, E2eeCrypto.SaltSize).ToArray();
        _keyEpoch = _entry.KeyEpoch;
        _fileKey = _entry.KeyEpoch >= 1 ? _fs.Keys.UnwrapFileKey(_entry) : _fs.Keys.DeriveFileKey(_fileSalt);
        byte[] first = _fs.Keys.DecryptChunk(encrypted, _fileKey, _entry.FileId, 0, revision,
            chunkEpoch > 0 ? chunkEpoch : _keyEpoch, _fileSalt);
        _fs.ChunkCache.Put(_entry.FileId, 0, first, hash);
        CryptographicOperations.ZeroMemory(first);
    }

    private async Task<byte[]> GetMutableChunkAsync(int index, CancellationToken ct)
    {
        if (_dirtyChunks.TryGetValue(index, out var dirty)) return dirty;
        byte[] chunk;
        if (!_truncatedAtOpen && _entry is not null && index < _initialChunkCount)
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
                bool newChunk = _entry is null || index >= _initialChunkCount;
                bool lengthChanged = _entry is not null && index == targetCount - 1
                    && desired != Math.Min(_fs.ChunkSizeValue, Math.Max(0, _initialLength - (long)index * _fs.ChunkSizeValue));
                if (newChunk || lengthChanged || _truncatedAtOpen)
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
        int chunkCount = E2eeCrypto.ComputeChunkCount(_length, _fs.ChunkSizeValue);
        long encryptedLength = E2eeCrypto.ComputeEncryptedLength(_length, _fs.ChunkSizeValue);
        await EnsureTargetChunksAsync(chunkCount, ct);
        string? fileId = null;
        string? lease = null;
        bool finalizeStarted = false;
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

            for (int index = 0; index < chunkCount; index++)
            {
                byte[] chunk = _dirtyChunks[index];
                byte[] encrypted = _fs.Keys.EncryptChunk(chunk, _fileKey!, fileId, index, 0, _keyEpoch, _fileSalt!, index == 0);
                try { await _fs.Api.UploadChunkAsync(_fs.VolumeNameValue, fileId, index, encrypted, lease!, false, _keyEpoch); }
                finally { CryptographicOperations.ZeroMemory(encrypted); }
            }
            finalizeStarted = true;
            await _fs.Api.FinalizeNewFileAsync(_fs.VolumeNameValue, fileId, encryptedLength, lease!, chunkCount);
            _entry = new E2eeFileEntry
            {
                FileId = fileId,
                EncryptedName = encryptedName,
                ParentDirectoryId = _parentDirectoryId,
                EncryptedLength = encryptedLength,
                ChunkCount = chunkCount,
                KeyEpoch = _keyEpoch,
                WrappedFileKey = wrapped,
                CreatedAt = DateTimeOffset.UtcNow,
                ModifiedAt = DateTimeOffset.UtcNow,
            };
            _initialLength = _length;
            _initialChunkCount = chunkCount;
            ReplaceLease(lease);
            ClearDirtyChunks();
            _fs.InvalidateCatalog();
        }
        catch
        {
            if (!finalizeStarted && fileId is not null && lease is not null)
            {
                try { await _fs.Api.DeleteFileAsync(_fs.VolumeNameValue, fileId, lease); }
                catch { }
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
        if (remote is not null)
        {
            _entry = remote;
            if (remote.KeyEpoch >= 1) _keyEpoch = remote.KeyEpoch;
        }
        int chunkCount = E2eeCrypto.ComputeChunkCount(_length, _fs.ChunkSizeValue);
        bool lengthChanged = _length != _initialLength || chunkCount != _initialChunkCount;
        if (!lengthChanged && _dirtyChunks.Count == 0) return;
        await EnsureTargetChunksAsync(chunkCount, ct);
        string lease = await EnsureLeaseAsync(ct);

        foreach (int index in _dirtyChunks.Keys.OrderBy(x => x).ToArray())
        {
            if (index >= chunkCount) continue;
            byte[] chunk = _dirtyChunks[index];
            var (hash, revision) = await _fs.GetChunkHashAsync(fileId, index, ct);
            int nextRevision = hash is null ? 0 : checked(revision + 1);
            byte[] encrypted = _fs.Keys.EncryptChunk(chunk, _fileKey!, fileId, index, nextRevision,
                _keyEpoch, _fileSalt!, index == 0);
            try { await _fs.Api.UploadChunkAsync(_fs.VolumeNameValue, fileId, index, encrypted, lease, true, _keyEpoch); }
            finally { CryptographicOperations.ZeroMemory(encrypted); }
        }

        long encryptedLength = E2eeCrypto.ComputeEncryptedLength(_length, _fs.ChunkSizeValue);
        await _fs.Api.FinalizeFileAsync(_fs.VolumeNameValue, fileId, encryptedLength, lease, chunkCount);
        _entry.EncryptedLength = encryptedLength;
        _entry.ChunkCount = chunkCount;
        _entry.ModifiedAt = DateTimeOffset.UtcNow;
        _initialLength = _length;
        _initialChunkCount = chunkCount;
        _truncatedAtOpen = false;
        ClearDirtyChunks();
        _fs.InvalidateCatalog();
    }

    private async Task<string> EnsureLeaseAsync(CancellationToken ct)
    {
        lock (_leaseSync)
        {
            if (_leaseToken is not null) return _leaseToken;
        }
        await AcquireLeaseAsync(ct);
        lock (_leaseSync) return _leaseToken ?? throw new IOException("書き込みリースを取得できませんでした。");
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

    public async ValueTask DisposeAsync()
    {
        if (_closed) return;
        if (_writable)
        {
            try { await FlushAsync(); }
            catch { /* close must still release the lease and key material */ }
        }
        _closed = true;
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
            try { await _fs.Api.ReleaseWriteLeaseAsync(_fs.VolumeNameValue, fileId, token); }
            catch { }
        }
        if (_fileKey is not null) CryptographicOperations.ZeroMemory(_fileKey);
        if (_fileSalt is not null) CryptographicOperations.ZeroMemory(_fileSalt);
        ClearDirtyChunks();
        _fileKey = null;
        _fileSalt = null;
        _fs.Unregister(this);
        _gate.Dispose();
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
