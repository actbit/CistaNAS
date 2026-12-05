namespace CistaNAS.Shared.Crypto.V3;

public sealed class V3KeyEnvelope
{
    public string Algorithm { get; set; } = V3Constants.KeyWrapCipherSuiteId;
    public byte[] Nonce { get; set; } = [];
    public byte[] Ciphertext { get; set; } = [];
    public byte[] Tag { get; set; } = [];
    public int KeyEpoch { get; set; }
    public int KeyGeneration { get; set; }
}

public sealed class V3UserCryptoRecord
{
    public int CryptoFormatVersion { get; set; } = V3Constants.CryptoFormatVersion;
    public string InstanceId { get; set; } = "";
    public string UserId { get; set; } = "";
    public byte[] PasswordSalt { get; set; } = [];
    public string KdfAlgorithm { get; set; } = V3Constants.PasswordKdfAlgorithm;
    public int KdfVersion { get; set; } = V3Constants.Argon2Version;
    public int MemoryCostKiB { get; set; } = 65536;
    public int TimeCost { get; set; } = 4;
    public int Parallelism { get; set; } = 4;
    public int OutputLength { get; set; } = V3Constants.KeySize;
    public int DerivationVersion { get; set; } = V3Constants.DerivationVersion;
    public string AuthenticationVerifier { get; set; } = "";
    public string ServerUserSecretReference { get; set; } = "";
    public List<V3IdentityPublicKeyRecord> IdentityPublicKeys { get; set; } = [];
    public List<V3EncryptedIdentityPrivateKeyRecord> EncryptedIdentityPrivateKeys { get; set; } = [];
}

public sealed class V3IdentityPublicKeyRecord
{
    public string KeyId { get; set; } = "";
    public string Algorithm { get; set; } = V3Constants.HybridKemSuiteId;
    public byte[] PublicKey { get; set; } = [];
    public string FingerprintSha256 { get; set; } = "";
    public int KeyGeneration { get; set; } = 1;
    public bool IsTofuConfirmed { get; set; }
}

public sealed class V3EncryptedIdentityPrivateKeyRecord
{
    public string KeyId { get; set; } = "";
    public V3KeyEnvelope Envelope { get; set; } = new();
}

public sealed class V3HybridE2eeVolumeKeyEnvelope
{
    public string Algorithm { get; set; } = V3Constants.HybridKemSuiteId + "+chacha20-poly1305";
    public string IdentityKeyId { get; set; } = "";
    public string RecipientUserId { get; set; } = "";
    public string VolumeId { get; set; } = "";
    public int KeyEpoch { get; set; }
    public byte[] Sntrup761Ciphertext { get; set; } = [];
    public byte[] FrodoKem1344ShakeCiphertext { get; set; } = [];
    public V3KeyEnvelope WrappedE2eeVolumeKey { get; set; } = new();
}

public sealed class V3VolumeCryptoRecord
{
    public int CryptoFormatVersion { get; set; } = V3Constants.CryptoFormatVersion;
    public string InstanceId { get; set; } = "";
    public string VolumeId { get; set; } = "";
    public string OwnerUserId { get; set; } = "";
    public string CipherSuiteId { get; set; } = V3Constants.PrivateCipherSuiteId;
    public int E2eeKeyEpoch { get; set; } = 1;
    public int ServerKeyEpoch { get; set; } = 1;
    public int ChunkSize { get; set; } = V3Constants.StandardChunkSize;
    public bool SharedMode { get; set; }
    public Dictionary<string, V3KeyEnvelope> UserWrappedE2eeKeys { get; set; } = new(StringComparer.Ordinal);
    public Dictionary<string, V3HybridE2eeVolumeKeyEnvelope> UserWrappedHybridE2eeKeys { get; set; } = new(StringComparer.Ordinal);
    public Dictionary<string, V3KeyEnvelope> UserWrappedServerKeys { get; set; } = new(StringComparer.Ordinal);
}

public sealed class V3FileCryptoRecord
{
    public int CryptoFormatVersion { get; set; } = V3Constants.CryptoFormatVersion;
    public string InstanceId { get; set; } = "";
    public string VolumeId { get; set; } = "";
    public string FileId { get; set; } = "";
    public string FileName { get; set; } = "";
    public int ClientFileKeyGeneration { get; set; } = 1;
    public int ServerFileKeyGeneration { get; set; } = 1;
    public V3KeyEnvelope WrappedClientFileDEK { get; set; } = new();
    public int ChunkCount { get; set; }
    public Dictionary<int, V3ChunkManifestEntry> ChunkManifest { get; set; } = new();
    public long FileLength { get; set; }
}

/// <summary>
/// 論理チャンクと、コミット済みの不変ストレージオブジェクトの対応。
/// 新しいチャンクは新規オブジェクトへ書き、FileCryptoRecord の原子的更新後にだけ現行扱いにする。
/// </summary>
public sealed class V3ChunkManifestEntry
{
    public string StorageObjectId { get; set; } = "";
    public int StorageChunkIndex { get; set; }
    public int Revision { get; set; }
    public int PayloadLength { get; set; }
    public string OuterCiphertextSha256 { get; set; } = "";
}

public sealed record V3PasswordKdfSpec(
    string Algorithm,
    int Version,
    int MemoryCostKiB,
    int TimeCost,
    int Parallelism,
    int OutputLength,
    int DerivationVersion,
    byte[] PasswordSalt)
{
    public static V3PasswordKdfSpec CreateDefault()
        => new(V3Constants.PasswordKdfAlgorithm, V3Constants.Argon2Version, 65536, 4, 4,
            V3Constants.KeySize, V3Constants.DerivationVersion,
            System.Security.Cryptography.RandomNumberGenerator.GetBytes(V3Constants.PasswordSaltSize));

    public void Validate()
    {
        if (!string.Equals(Algorithm, V3Constants.PasswordKdfAlgorithm, StringComparison.Ordinal))
            throw new InvalidDataException($"未知の v3 パスワード KDF です: {Algorithm}");
        if (Version != V3Constants.Argon2Version)
            throw new InvalidDataException($"Argon2id バージョンが非対応です: {Version:X}");
        if (OutputLength != V3Constants.KeySize)
            throw new InvalidDataException("v3 の PasswordRoot 出力長は 32 バイト固定です。");
        if (DerivationVersion != V3Constants.DerivationVersion)
            throw new InvalidDataException($"導出バージョンが非対応です: {DerivationVersion}");
        if (PasswordSalt is null || PasswordSalt.Length != V3Constants.PasswordSaltSize)
            throw new InvalidDataException($"PasswordSalt は {V3Constants.PasswordSaltSize} バイト固定です。");
        if (!CistaNAS.Shared.Crypto.Argon2idKdf.IsWithinVerifyLimits(TimeCost, MemoryCostKiB, Parallelism))
            throw new InvalidDataException("Argon2id パラメータが許容範囲外です。");
        try
        {
            CistaNAS.Shared.Crypto.Argon2idKdf.ValidateParams(TimeCost, MemoryCostKiB, Parallelism);
        }
        catch (ArgumentOutOfRangeException ex)
        {
            throw new InvalidDataException("Argon2id パラメータが不正です。", ex);
        }
    }
}

public sealed record V3ChunkContext(
    string InstanceId,
    string VolumeId,
    string FileId,
    string FileName,
    long FileLength,
    int ChunkIndex,
    int Revision,
    int E2eeKeyEpoch,
    int ServerKeyEpoch,
    int FileKeyGeneration,
    int PayloadLength,
    string CipherSuiteId = V3Constants.PrivateCipherSuiteId)
{
    public void Validate()
    {
        if (string.IsNullOrWhiteSpace(InstanceId)) throw new ArgumentException("InstanceId が空です。", nameof(InstanceId));
        if (string.IsNullOrWhiteSpace(VolumeId)) throw new ArgumentException("VolumeId が空です。", nameof(VolumeId));
        if (string.IsNullOrWhiteSpace(FileId)) throw new ArgumentException("FileId が空です。", nameof(FileId));
        if (string.IsNullOrWhiteSpace(FileName)) throw new ArgumentException("FileName が空です。", nameof(FileName));
        if (FileLength < 0) throw new ArgumentOutOfRangeException(nameof(FileLength));
        if (ChunkIndex < 0) throw new ArgumentOutOfRangeException(nameof(ChunkIndex));
        if (Revision < 0) throw new ArgumentOutOfRangeException(nameof(Revision));
        if (E2eeKeyEpoch < 1) throw new ArgumentOutOfRangeException(nameof(E2eeKeyEpoch));
        if (ServerKeyEpoch < 1) throw new ArgumentOutOfRangeException(nameof(ServerKeyEpoch));
        if (FileKeyGeneration < 1) throw new ArgumentOutOfRangeException(nameof(FileKeyGeneration));
        if (PayloadLength < 0 || PayloadLength > V3Constants.StandardChunkSize)
            throw new ArgumentOutOfRangeException(nameof(PayloadLength));
        if (FileLength == 0)
        {
            if (ChunkIndex != 0 || PayloadLength != 0)
                throw new ArgumentException("空ファイルのチャンクコンテキストが不正です。", nameof(FileLength));
        }
        else
        {
            long chunkStart = checked((long)ChunkIndex * V3Constants.StandardChunkSize);
            if (chunkStart >= FileLength)
                throw new ArgumentException("ChunkIndex がファイル長を超えています。", nameof(ChunkIndex));
            long remaining = FileLength - chunkStart;
            int expectedLength = (int)Math.Min(V3Constants.StandardChunkSize, remaining);
            if (PayloadLength != expectedLength)
                throw new ArgumentException("PayloadLength がファイル長とチャンク位置に一致しません。", nameof(PayloadLength));
        }
        if (!string.Equals(CipherSuiteId, V3Constants.PrivateCipherSuiteId, StringComparison.Ordinal))
            throw new InvalidDataException($"未知の v3 cipher suite です: {CipherSuiteId}");
    }
}
