using System.Security.Cryptography;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto;

namespace CistaNAS.FileSystem;

/// <summary>
/// 共通E2EE層の鍵コンテナ。秘密鍵はサーバーへ渡さず、Dispose時にRAM上の配列をゼロ化する。
/// v1はmaster key、v2はepochごとのGroupKeyを使い、両方を同じファイルシステム層から扱う。
/// </summary>
public sealed class E2eeKeyRing : IDisposable
{
    private byte[]? _masterKey;
    private readonly Dictionary<int, byte[]> _groupKeys = new();
    private int _disposed;

    public E2eeKeyRing(byte[] masterKey)
        : this(masterKey, null, null)
    {
    }

    /// <summary>v2のGroupKeyに加えて、残置v1ファイル用のmaster keyを保持する。</summary>
    public E2eeKeyRing(byte[]? masterKey, string? volumeId, IReadOnlyDictionary<int, byte[]>? groupKeys)
    {
        if (masterKey is not null)
        {
            ValidateKey(masterKey, E2eeCrypto.MasterKeySize);
            _masterKey = (byte[])masterKey.Clone();
        }
        if (groupKeys is not null && groupKeys.Count > 0)
        {
            if (string.IsNullOrWhiteSpace(volumeId)) throw new ArgumentException("VolumeId is required.", nameof(volumeId));
            VolumeId = volumeId;
        }
        else if (masterKey is null)
        {
            throw new ArgumentException("A master key or GroupKey is required.", nameof(masterKey));
        }
        foreach (var (epoch, key) in groupKeys ?? new Dictionary<int, byte[]>())
        {
            if (epoch < 1) throw new ArgumentOutOfRangeException(nameof(groupKeys), "GroupKey epoch must be positive.");
            ValidateKey(key, E2eeV2.GroupKeySize);
            _groupKeys.Add(epoch, (byte[])key.Clone());
        }
    }

    public E2eeKeyRing(string volumeId, IReadOnlyDictionary<int, byte[]> groupKeys)
        : this(null, volumeId, groupKeys)
    {
    }

    public bool UseChaCha20 { get; init; }
    public string? VolumeId { get; }
    public bool IsV2 => _groupKeys.Count > 0;
    public int CurrentEpoch => _groupKeys.Count == 0 ? 0 : _groupKeys.Keys.Max();
    public IReadOnlyCollection<int> Epochs => _groupKeys.Keys;

    public string EncryptName(string name)
    {
        ThrowIfDisposed();
        return E2eeCrypto.EncryptFilename(name, MetadataKey());
    }

    public bool TryDecryptName(string encryptedName, int preferredEpoch, out string? name)
    {
        ThrowIfDisposed();
        if (_masterKey is not null && (!IsV2 || preferredEpoch == 0))
        {
            try
            {
                name = E2eeCrypto.DecryptFilename(encryptedName, _masterKey
                    ?? throw new InvalidOperationException("v1 master key is unavailable."));
                return true;
            }
            catch (CryptographicException) { name = null; }
            catch (FormatException) { name = null; }
        }

        if (!IsV2)
        {
            name = null;
            return false;
        }

        foreach (int epoch in CandidateEpochs(preferredEpoch))
        {
            try
            {
                name = E2eeCrypto.DecryptFilename(encryptedName, _groupKeys[epoch]);
                return true;
            }
            catch (CryptographicException) { }
            catch (FormatException) { }
        }
        name = null;
        return false;
    }

    public byte[] CreateFileKey()
    {
        ThrowIfDisposed();
        return IsV2 ? E2eeV2.GenerateFileKey() : E2eeCrypto.DeriveFileKey(_masterKey!, E2eeCrypto.GenerateFileSalt());
    }

    public byte[] DeriveFileKey(byte[] salt)
    {
        ThrowIfDisposed();
        return E2eeCrypto.DeriveFileKey(_masterKey ?? throw new InvalidOperationException("v1 master key is unavailable."), salt);
    }

    public WrappedAeadKey WrapFileKey(byte[] fileKey, string fileId, int epoch)
    {
        ThrowIfDisposed();
        if (!IsV2 || epoch < 1 || !_groupKeys.TryGetValue(epoch, out var groupKey))
            throw new InvalidOperationException("The requested GroupKey epoch is unavailable.");
        var (nonce, ciphertext, tag) = E2eeV2.WrapFileKey(fileKey, groupKey, VolumeId!, fileId, epoch);
        return new WrappedAeadKey { Algorithm = "aes-256-gcm", Nonce = nonce, Ciphertext = ciphertext, Tag = tag };
    }

    public byte[] UnwrapFileKey(E2eeFileEntry entry)
    {
        ThrowIfDisposed();
        if (entry.WrappedFileKey is null || !IsV2)
            throw new InvalidDataException("v2ファイルのWrappedFileKeyがありません。");
        if (!_groupKeys.TryGetValue(entry.KeyEpoch, out var groupKey))
            throw new UnauthorizedAccessException("このファイルを復号するGroupKey epochがありません。");
        try
        {
            return E2eeV2.UnwrapFileKey(entry.WrappedFileKey.Nonce, entry.WrappedFileKey.Ciphertext,
                entry.WrappedFileKey.Tag, groupKey, VolumeId!, entry.FileId, entry.KeyEpoch);
        }
        catch (CryptographicException ex)
        {
            throw new E2eeIntegrityException("ファイル鍵の認証に失敗しました。", ex);
        }
    }

    public byte[] EncryptChunk(byte[] plain, byte[] fileKey, string fileId, int index, int revision,
        int keyEpoch, byte[] salt, bool first)
    {
        ThrowIfDisposed();
        return keyEpoch >= 1
            ? E2eeV2.EncryptChunk(plain, fileKey,
                new E2eeChunkContext(VolumeId!, fileId, index, revision, keyEpoch), first, salt, UseChaCha20)
            : E2eeCrypto.EncryptChunk(plain, fileKey, index, salt, first, revision, E2eeCrypto.ChunkAlgorithm(UseChaCha20));
    }

    public byte[] DecryptChunk(byte[] encrypted, byte[] fileKey, string fileId, int index, int revision,
        int keyEpoch, byte[] salt)
    {
        ThrowIfDisposed();
        try
        {
            return keyEpoch >= 1
                ? E2eeV2.DecryptChunk(encrypted, fileKey,
                    new E2eeChunkContext(VolumeId!, fileId, index, revision, keyEpoch), salt, UseChaCha20)
                : E2eeCrypto.DecryptChunk(encrypted, fileKey, index, salt, revision, E2eeCrypto.ChunkAlgorithm(UseChaCha20));
        }
        catch (CryptographicException ex)
        {
            throw new E2eeIntegrityException("チャンクの認証に失敗しました。", ex);
        }
    }

    internal byte[] MetadataKey()
    {
        ThrowIfDisposed();
        if (!IsV2) return _masterKey!;
        return _groupKeys[CurrentEpoch];
    }

    private IEnumerable<int> CandidateEpochs(int preferredEpoch)
    {
        if (preferredEpoch > 0 && _groupKeys.ContainsKey(preferredEpoch))
            yield return preferredEpoch;
        foreach (int epoch in _groupKeys.Keys.OrderByDescending(x => x))
            if (epoch != preferredEpoch) yield return epoch;
    }

    private static void ValidateKey(byte[] key, int length)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length != length) throw new ArgumentException($"鍵長は{length}バイトである必要があります。", nameof(key));
    }

    private void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(_disposed != 0, this);

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        if (_masterKey is not null) CryptographicOperations.ZeroMemory(_masterKey);
        foreach (byte[] key in _groupKeys.Values) CryptographicOperations.ZeroMemory(key);
        _masterKey = null;
        _groupKeys.Clear();
    }
}
