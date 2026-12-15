using System.Security.Cryptography;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto;

namespace CistaNAS.Mobile.Core.Services;

/// <summary>サーバーの必要な範囲／暗号化チャンクだけを取得する。ディスクへの保存は行わない。</summary>
public sealed class StreamingFileService(CistaNasApiClient api, E2eeSession session)
{
    public ReadOnlyFileContent OpenServerFile(string volume, string path, FileMetadata metadata, CancellationToken ct)
        => new ServerContent(api, volume, path, metadata.Length, ct);

    public async Task<ReadOnlyFileContent> OpenE2eeFileAsync(string volume, string name, E2eeFileEntry entry,
        CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        int chunkSize = session.GetChunkSize(volume);
        string fileId = entry.FileId;
        long contentGeneration = entry.ContentGeneration;
        int keyEpoch = entry.KeyEpoch;
        bool usesChaCha20 = api.UsesChaCha20(volume);
        long length = E2eeFileTransferService.ComputePlainLength(entry);
        if (length < 0 || entry.ChunkCount != E2eeCrypto.ComputeChunkCount(length, chunkSize))
            throw new InvalidDataException("暗号化ファイルのサイズ情報が不正です。");
        byte[]? key = null;
        byte[]? salt = null;
        byte[]? firstPlain = null;
        try
        {
            // v2の鍵状態はAPI待機前にスナップショットし、セッション終了のゼロ消去と競合させない。
            string? volumeId = null;
            byte[]? master = null;
            if (keyEpoch > 0)
            {
                var state = session.GetV2State(volume);
                volumeId = state.VolumeIdString;
                var wrapped = entry.WrappedFileKey ?? throw new InvalidDataException("ファイルの復号鍵がありません。");
                key = E2eeV2.UnwrapFileKey(wrapped.Nonce, wrapped.Ciphertext, wrapped.Tag,
                    state.GetGroupKey(keyEpoch), volumeId, fileId, keyEpoch);
            }
            else master = (byte[])session.GetMasterKey(volume).Clone();
            string? transportVolumeId;
            byte[]? first = null;
            int revision;
            int epoch;
            try
            {
                transportVolumeId = await api.ResolveChunkVolumeIdentityAsync(volume, volumeId, ct).ConfigureAwait(false);
                (first, revision, epoch) = await api.DownloadChunkForUnlockedVolumeAsync(volume, transportVolumeId, fileId, 0, ct,
                    checked(chunkSize + E2eeCrypto.SaltSize + E2eeCrypto.ChunkOverhead),
                    contentGeneration).ConfigureAwait(false);
                if (first.Length < E2eeCrypto.SaltSize + E2eeCrypto.ChunkOverhead)
                    throw new InvalidDataException("先頭チャンクが不正です。");
                if (master is not null) key = E2eeCrypto.DeriveFileKey(master, first[..E2eeCrypto.SaltSize]);
            }
            catch
            {
                if (first is not null) CryptographicOperations.ZeroMemory(first);
                throw;
            }
            finally
            {
                if (master is not null) CryptographicOperations.ZeroMemory(master);
            }
            salt = first![..E2eeCrypto.SaltSize];
            try
            {
                firstPlain = volumeId is null
                    ? E2eeCrypto.DecryptChunk(first, key!, 0, salt, revision, algorithm: E2eeCrypto.ChunkAlgorithm(usesChaCha20))
                    : E2eeV2.DecryptChunk(first, key!, new E2eeChunkContext(volumeId, fileId, 0,
                        revision, epoch > 0 ? epoch : keyEpoch), salt, usesChaCha20);
                ValidatePlainChunkLength(firstPlain, 0, length, chunkSize);
            }
            finally { CryptographicOperations.ZeroMemory(first); }

            // Open only authenticates chunk zero (needed for the file salt). Later chunks
            // are authenticated on demand, before any bytes from them reach the viewer.
            ct.ThrowIfCancellationRequested();
            var content = new E2eeContent(api, volume, name, length, fileId, chunkSize,
                keyEpoch, volumeId, transportVolumeId, key!, salt!, firstPlain, contentGeneration, usesChaCha20, ct);
            key = null;
            salt = null;
            firstPlain = null; // contentが所有し、閉じる時に消去する。
            return content;
        }
        finally
        {
            if (key is not null) CryptographicOperations.ZeroMemory(key);
            if (salt is not null) CryptographicOperations.ZeroMemory(salt);
            if (firstPlain is not null) CryptographicOperations.ZeroMemory(firstPlain);
        }
    }

    private static void ValidatePlainChunkLength(byte[] plain, int index, long totalLength, int chunkSize)
    {
        try
        {
            int expected = checked((int)Math.Min(chunkSize, totalLength - (long)index * chunkSize));
            if (expected < 0 || plain.Length != expected)
                throw new InvalidDataException($"チャンク {index} の長さが不正です。");
        }
        catch
        {
            CryptographicOperations.ZeroMemory(plain);
            throw;
        }
    }

    private sealed class ServerContent(CistaNasApiClient api, string volume, string path, long length, CancellationToken ct)
        : ReadOnlyFileContent(Path.GetFileName(path), length, ct)
    {
        private readonly FileRangeVersion _version = new();

        // One RAM-only window serves consecutive player callbacks. An out-of-window
        // seek wipes it before requesting a new authenticated range.
        private const int ReadWindowBytes = 256 * 1024;
        private byte[] _window = [];
        private long _windowStart;
        private long _windowFetchedAt;

        protected override async ValueTask<int> ReadCoreAsync(long offset, Memory<byte> destination, CancellationToken ct)
        {
            if (offset < _windowStart || offset - _windowStart > _window.Length - destination.Length
                || System.Diagnostics.Stopwatch.GetElapsedTime(_windowFetchedAt) >= TimeSpan.FromSeconds(1))
            {
                ClearBuffers();
                int count = (int)Math.Min(ReadWindowBytes, Length - offset);
                _window = await api.DownloadFileRangeAsync(volume, path, offset, count, ct,
                    requireExactRange: true, version: _version).ConfigureAwait(false);
                _windowStart = offset;
                _windowFetchedAt = System.Diagnostics.Stopwatch.GetTimestamp();
            }

            _window.AsMemory((int)(offset - _windowStart), destination.Length).CopyTo(destination);
            return destination.Length;
        }

        protected override void ClearBuffers()
        {
            CryptographicOperations.ZeroMemory(_window);
            _window = [];
        }
    }

    private sealed class E2eeContent(CistaNasApiClient api, string volume, string name, long length, string fileId,
        int chunkSize, int keyEpoch, string? volumeId, string? transportVolumeId, byte[] key, byte[] salt, byte[] first,
        long contentGeneration, bool usesChaCha20, CancellationToken ct)
        : ReadOnlyFileContent(name, length, ct)
    {
        private int _index;
        private byte[] _plain = first;

        protected override async ValueTask<int> ReadCoreAsync(long offset, Memory<byte> destination, CancellationToken ct)
        {
            int copied = 0;
            while (copied < destination.Length)
            {
                long position = offset + copied;
                int index = checked((int)(position / chunkSize));
                if (index != _index)
                {
                    CryptographicOperations.ZeroMemory(_plain);
                    _plain = [];
                    _index = -1;
                    var (bytes, revision, epoch) = await api.DownloadChunkForUnlockedVolumeAsync(volume, transportVolumeId, fileId, index, ct,
                        checked(chunkSize + E2eeCrypto.SaltSize + E2eeCrypto.ChunkOverhead),
                        contentGeneration).ConfigureAwait(false);
                    try
                    {
                        if (index == 0 && !bytes.AsSpan(0, Math.Min(bytes.Length, E2eeCrypto.SaltSize)).SequenceEqual(salt))
                            throw new InvalidDataException("表示中にファイルが置き換えられました。");
                        byte[] plain = volumeId is null
                            ? E2eeCrypto.DecryptChunk(bytes, key, index, salt, revision, algorithm: E2eeCrypto.ChunkAlgorithm(usesChaCha20))
                            : E2eeV2.DecryptChunk(bytes, key, new E2eeChunkContext(volumeId, fileId, index,
                                revision, epoch > 0 ? epoch : keyEpoch), salt, usesChaCha20);
                        ValidatePlainChunkLength(plain, index, Length, chunkSize);
                        _plain = plain;
                        _index = index;
                    }
                    finally { CryptographicOperations.ZeroMemory(bytes); }
                }
                int start = (int)(position % chunkSize);
                int count = Math.Min(_plain.Length - start, destination.Length - copied);
                _plain.AsMemory(start, count).CopyTo(destination[copied..]);
                copied += count;
            }
            return copied;
        }

        protected override void ClearBuffers()
        {
            CryptographicOperations.ZeroMemory(_plain);
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(salt);
            _plain = [];
        }
    }
}
