using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V3;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Storage;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Options;

namespace CistaNAS.Web.Crypto.V3;

public sealed class V3UserCryptoState : IDisposable
{
    public required V3UserCryptoRecord Record { get; init; }
    public required byte[] ServerUserSecret { get; init; }

    public void Dispose() => CryptographicOperations.ZeroMemory(ServerUserSecret);
}

/// <summary>
/// v3 の鍵メタデータ保存。平文の ServerUserSecret / VolumeKey / UnlockKey は保存しない。
/// ServerUserSecret だけはサーバーの Data Protection key ring で保護し、
/// ClientUnlockKey・ServerUnlockKey はこの層に渡しても永続化しない。
/// </summary>
public sealed class V3KeyStore
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
    private readonly IStorageProvider _storage;
    private readonly IDataProtector _secretProtector;

    public V3KeyStore(
        IStorageProvider storage,
        IDataProtectionProvider dataProtectionProvider,
        IOptions<CistaNasOptions> options)
    {
        _storage = storage;
        _secretProtector = dataProtectionProvider.CreateProtector(options.Value.V3.SecretProtectorPurpose);
    }

    public async Task<V3UserCryptoState?> LoadUserAsync(string userId, CancellationToken ct = default)
    {
        byte[]? data = await _storage.ReadAsync(UserPath(userId), ct);
        if (data is null) return null;
        var envelope = JsonSerializer.Deserialize<ProtectedUserRecord>(data, JsonOptions)
            ?? throw new InvalidDataException("v3 ユーザー暗号レコードを読み込めません。");
        ValidateUserRecord(envelope.Record, userId);
        byte[] secret = _secretProtector.Unprotect(Convert.FromBase64String(envelope.ProtectedServerUserSecret));
        try
        {
            V3Constants.ValidateKey(secret, "ServerUserSecret");
            return new V3UserCryptoState { Record = envelope.Record, ServerUserSecret = secret };
        }
        catch
        {
            CryptographicOperations.ZeroMemory(secret);
            throw;
        }
    }

    public async Task<V3UserCryptoState> InitializeUserAsync(
        string instanceId, string userId, V3PasswordKdfSpec kdf, string authenticationVerifier,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(instanceId);
        ArgumentException.ThrowIfNullOrEmpty(userId);
        ArgumentException.ThrowIfNullOrEmpty(authenticationVerifier);
        ArgumentNullException.ThrowIfNull(kdf);
        kdf.Validate();

        // 初期化は check-then-write なので、同一ユーザーの並行初期化を直列化する。
        using IDisposable mutationLock = await AcquireUserLockAsync(userId, ct);
        V3UserCryptoState? existing = await LoadUserAsync(userId, ct);
        if (existing is not null)
        {
            existing.Dispose();
            throw new InvalidOperationException($"ユーザー '{userId}' の v3 暗号レコードは既に初期化されています。");
        }

        byte[] secret = ServerKeyEnvelope.GenerateServerUserSecret();
        var record = new V3UserCryptoRecord
        {
            InstanceId = instanceId,
            UserId = userId,
            PasswordSalt = kdf.PasswordSalt.ToArray(),
            KdfAlgorithm = kdf.Algorithm,
            KdfVersion = kdf.Version,
            MemoryCostKiB = kdf.MemoryCostKiB,
            TimeCost = kdf.TimeCost,
            Parallelism = kdf.Parallelism,
            OutputLength = kdf.OutputLength,
            DerivationVersion = kdf.DerivationVersion,
            AuthenticationVerifier = authenticationVerifier,
            ServerUserSecretReference = ComputeSecretReference(instanceId, userId),
        };
        try
        {
            await SaveUserAsync(record, secret, ct);
            return new V3UserCryptoState { Record = record, ServerUserSecret = secret };
        }
        catch
        {
            CryptographicOperations.ZeroMemory(secret);
            throw;
        }
    }

    public async Task SaveUserAsync(V3UserCryptoRecord record, byte[] serverUserSecret,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(record);
        ValidateUserRecord(record, record.UserId);
        V3Constants.ValidateKey(serverUserSecret, nameof(serverUserSecret));

        byte[] protectedSecret = _secretProtector.Protect(serverUserSecret.ToArray());
        try
        {
            var envelope = new ProtectedUserRecord
            {
                Record = record,
                ProtectedServerUserSecret = Convert.ToBase64String(protectedSecret),
            };
            await WriteJsonAtomicAsync(UserPath(record.UserId), envelope, ct);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(protectedSecret);
        }
    }

    public async Task<V3VolumeCryptoRecord?> LoadVolumeAsync(string volumeId, CancellationToken ct = default)
    {
        byte[]? data = await _storage.ReadAsync(VolumePath(volumeId), ct);
        if (data is null) return null;
        var record = JsonSerializer.Deserialize<V3VolumeCryptoRecord>(data, JsonOptions)
            ?? throw new InvalidDataException("v3 ボリューム暗号レコードを読み込めません。");
        ValidateVolumeRecord(record, volumeId);
        return record;
    }

    public async Task<IReadOnlyList<V3VolumeCryptoRecord>> ListVolumesAsync(CancellationToken ct = default)
    {
        var result = new List<V3VolumeCryptoRecord>();
        foreach (string path in await _storage.ListAsync("v3/volumes/", ct))
        {
            byte[]? data = await _storage.ReadAsync(path, ct);
            if (data is null) continue;
            var record = JsonSerializer.Deserialize<V3VolumeCryptoRecord>(data, JsonOptions)
                ?? throw new InvalidDataException("v3 ボリューム暗号レコードを読み込めません。");
            ValidateVolumeRecord(record, record.VolumeId);
            string fileName = path[(path.LastIndexOf('/') + 1)..];
            if (!string.Equals(fileName, HashId(record.VolumeId) + ".json", StringComparison.Ordinal))
                throw new InvalidDataException("v3 ボリューム暗号レコードの保存先が識別子と一致しません。");
            result.Add(record);
        }
        return result;
    }

    public Task SaveVolumeAsync(V3VolumeCryptoRecord record, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(record);
        ValidateVolumeRecord(record, record.VolumeId);
        return WriteJsonAtomicAsync(VolumePath(record.VolumeId), record, ct);
    }

    public Task DeleteVolumeAsync(string volumeId, CancellationToken ct = default)
        => _storage.DeleteAsync(VolumePath(volumeId), ct);

    public async Task<V3FileCryptoRecord?> LoadFileAsync(string volumeId, string fileId, CancellationToken ct = default)
    {
        byte[]? data = await _storage.ReadAsync(FilePath(volumeId, fileId), ct);
        if (data is null) return null;
        var record = JsonSerializer.Deserialize<V3FileCryptoRecord>(data, JsonOptions)
            ?? throw new InvalidDataException("v3 ファイル暗号レコードを読み込めません。");
        if (record.CryptoFormatVersion != V3Constants.CryptoFormatVersion
            || !string.Equals(record.VolumeId, volumeId, StringComparison.Ordinal)
            || !string.Equals(record.FileId, fileId, StringComparison.Ordinal))
            throw new InvalidDataException("v3 ファイル暗号レコードの識別子または形式が不正です。");
        ValidateFileRecord(record, volumeId, fileId);
        return record;
    }

    public async Task<IReadOnlyList<V3FileCryptoRecord>> ListFilesAsync(
        string volumeId, CancellationToken ct = default)
    {
        var result = new List<V3FileCryptoRecord>();
        foreach (string path in await _storage.ListAsync($"v3/files/{HashId(volumeId)}/", ct))
        {
            byte[]? data = await _storage.ReadAsync(path, ct);
            if (data is null) continue;
            var record = JsonSerializer.Deserialize<V3FileCryptoRecord>(data, JsonOptions)
                ?? throw new InvalidDataException("v3 ファイル暗号レコードを読み込めません。");
            ValidateFileRecord(record, volumeId, record.FileId);
            if (!string.Equals(path, FilePath(volumeId, record.FileId), StringComparison.Ordinal))
                throw new InvalidDataException("v3 ファイル暗号レコードの保存先が識別子と一致しません。");
            result.Add(record);
        }
        return result;
    }

    public Task SaveFileAsync(V3FileCryptoRecord record, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(record);
        ValidateFileRecord(record, record.VolumeId, record.FileId);
        return WriteJsonAtomicAsync(FilePath(record.VolumeId, record.FileId), record, ct);
    }

    public Task DeleteFileAsync(string volumeId, string fileId, CancellationToken ct = default)
        => _storage.DeleteAsync(FilePath(volumeId, fileId), ct);

    public Task DeleteUserAsync(string userId, CancellationToken ct = default)
        => _storage.DeleteAsync(UserPath(userId), ct);

    public async Task<bool> HasFilesAsync(string volumeId, CancellationToken ct = default)
        => (await _storage.ListAsync($"v3/files/{HashId(volumeId)}/", ct)).Count > 0;

    public Task<IDisposable> AcquireUserLockAsync(string userId, CancellationToken ct = default)
        => _storage.AcquireLockAsync($"v3/mutations/user/{HashId(userId)}", ct);

    public Task<IDisposable> AcquireVolumeLockAsync(string volumeId, CancellationToken ct = default)
        => _storage.AcquireLockAsync($"v3/mutations/volume/{HashId(volumeId)}", ct);

    private async Task WriteJsonAtomicAsync<T>(string path, T value, CancellationToken ct)
    {
        using var ms = new MemoryStream();
        await JsonSerializer.SerializeAsync(ms, value, JsonOptions, ct);
        ms.Position = 0;
        await _storage.WriteAtomicAsync(path, ms, ct);
    }

    private static void ValidateUserRecord(V3UserCryptoRecord record, string expectedUserId)
    {
        if (record.CryptoFormatVersion != V3Constants.CryptoFormatVersion
            || !string.Equals(record.UserId, expectedUserId, StringComparison.Ordinal)
            || string.IsNullOrWhiteSpace(record.InstanceId)
            || record.PasswordSalt is null
            || record.PasswordSalt.Length != V3Constants.PasswordSaltSize
            || record.KdfVersion != V3Constants.Argon2Version
            || record.OutputLength != V3Constants.KeySize
            || record.DerivationVersion != V3Constants.DerivationVersion
            || !string.Equals(record.KdfAlgorithm, V3Constants.PasswordKdfAlgorithm, StringComparison.Ordinal)
            || !Argon2idKdf.IsWithinVerifyLimits(record.TimeCost, record.MemoryCostKiB, record.Parallelism)
            || string.IsNullOrWhiteSpace(record.AuthenticationVerifier)
            || record.IdentityPublicKeys is null
            || record.EncryptedIdentityPrivateKeys is null
            || record.IdentityPublicKeys.Any(key => key is null || string.IsNullOrWhiteSpace(key.KeyId))
            || record.EncryptedIdentityPrivateKeys.Any(key => key is null || string.IsNullOrWhiteSpace(key.KeyId))
            || record.IdentityPublicKeys.Select(key => key.KeyId).Distinct(StringComparer.Ordinal).Count()
                != record.IdentityPublicKeys.Count
            || record.EncryptedIdentityPrivateKeys.Select(key => key.KeyId).Distinct(StringComparer.Ordinal).Count()
                != record.EncryptedIdentityPrivateKeys.Count
            || !record.IdentityPublicKeys.Select(key => key.KeyId)
                .ToHashSet(StringComparer.Ordinal)
                .SetEquals(record.EncryptedIdentityPrivateKeys.Select(key => key.KeyId)))
            throw new InvalidDataException("v3 ユーザー暗号レコードの形式が不正です。");
    }

    private static void ValidateVolumeRecord(V3VolumeCryptoRecord record, string expectedVolumeId)
    {
        if (record.CryptoFormatVersion != V3Constants.CryptoFormatVersion
            || !string.Equals(record.VolumeId, expectedVolumeId, StringComparison.Ordinal)
            || string.IsNullOrWhiteSpace(record.InstanceId)
            || string.IsNullOrWhiteSpace(record.VolumeId)
            || string.IsNullOrWhiteSpace(record.OwnerUserId)
            || !string.Equals(record.CipherSuiteId, V3Constants.PrivateCipherSuiteId, StringComparison.Ordinal)
            || record.E2eeKeyEpoch < 1 || record.ServerKeyEpoch < 1
            || record.ChunkSize != V3Constants.StandardChunkSize
            || record.UserWrappedE2eeKeys is null
            || record.UserWrappedHybridE2eeKeys is null
            || record.UserWrappedServerKeys is null
            || record.UserWrappedE2eeKeys.Keys.Intersect(record.UserWrappedHybridE2eeKeys.Keys, StringComparer.Ordinal).Any()
            || record.UserWrappedServerKeys.Keys.Any(userId =>
                !record.UserWrappedE2eeKeys.ContainsKey(userId)
                && !record.UserWrappedHybridE2eeKeys.ContainsKey(userId)))
            throw new InvalidDataException("v3 ボリューム暗号レコードの形式が不正です。");
    }

    private static void ValidateFileRecord(V3FileCryptoRecord record, string expectedVolumeId, string expectedFileId)
    {
        if (record.CryptoFormatVersion != V3Constants.CryptoFormatVersion
            || string.IsNullOrWhiteSpace(record.InstanceId)
            || !string.Equals(record.VolumeId, expectedVolumeId, StringComparison.Ordinal)
            || string.IsNullOrWhiteSpace(record.FileId)
            || !string.Equals(record.FileId, expectedFileId, StringComparison.Ordinal)
            || string.IsNullOrEmpty(record.FileName)
            || record.FileName.Length > 1024
            || record.FileName.Contains('\0')
            || record.FileLength < 0
            || record.ChunkCount != ExpectedChunkCount(record.FileLength)
            || record.ClientFileKeyGeneration < 1
            || record.ServerFileKeyGeneration < 1
            || record.ClientFileKeyGeneration != record.ServerFileKeyGeneration
            || record.WrappedClientFileDEK is null
            || !string.Equals(record.WrappedClientFileDEK.Algorithm, V3Constants.KeyWrapCipherSuiteId, StringComparison.Ordinal)
            || record.WrappedClientFileDEK.Nonce.Length != V3Constants.NonceSize
            || record.WrappedClientFileDEK.Tag.Length != V3Constants.TagSize
            || record.WrappedClientFileDEK.Ciphertext.Length != V3Constants.KeySize
            || record.WrappedClientFileDEK.KeyEpoch < 1
            || record.WrappedClientFileDEK.KeyGeneration != record.ClientFileKeyGeneration
            || record.ChunkManifest is null
            || record.ChunkManifest.Keys.Any(index => index < 0 || index >= record.ChunkCount)
            || record.ChunkManifest.Values.Any(entry => !IsValidManifestEntry(record, entry))
            || record.ChunkManifest.Values.Select(entry => entry.StorageObjectId).Distinct(StringComparer.Ordinal).Count()
                != record.ChunkManifest.Count)
            throw new InvalidDataException("v3 ファイル暗号レコードが不正です。");
    }

    private static int ExpectedChunkCount(long fileLength)
    {
        if (fileLength < 0) throw new InvalidDataException("v3 ファイル長が不正です。");
        long count = fileLength == 0
            ? 0
            : checked(((fileLength - 1) / V3Constants.StandardChunkSize) + 1);
        if (count > int.MaxValue)
            throw new InvalidDataException("v3 チャンク数が上限を超えています。");
        return (int)count;
    }

    private static bool IsValidManifestEntry(V3FileCryptoRecord record, V3ChunkManifestEntry? entry)
    {
        if (entry is null
            || entry.StorageChunkIndex != 0
            || entry.Revision < 0
            || entry.PayloadLength < 1
            || entry.PayloadLength > V3Constants.StandardChunkSize
            || string.IsNullOrWhiteSpace(entry.StorageObjectId)
            || string.IsNullOrWhiteSpace(entry.OuterCiphertextSha256)
            || entry.OuterCiphertextSha256.Length != 64
            || entry.OuterCiphertextSha256.Any(ch => !Uri.IsHexDigit(ch)))
            return false;

        string prefix = record.FileId + "/v3/";
        if (!entry.StorageObjectId.StartsWith(prefix, StringComparison.Ordinal))
            return false;
        string version = entry.StorageObjectId[prefix.Length..];
        return Guid.TryParseExact(version, "N", out _);
    }

    private static string ComputeSecretReference(string instanceId, string userId)
        => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(
            $"CistaNAS/v3/server-user-secret/{instanceId}/{userId}")));

    private static string UserPath(string userId) => $"v3/users/{HashId(userId)}.json";
    private static string VolumePath(string volumeId) => $"v3/volumes/{HashId(volumeId)}.json";
    private static string FilePath(string volumeId, string fileId)
        => $"v3/files/{HashId(volumeId)}/{HashId(fileId)}.json";

    private static string HashId(string value)
        => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));

    private sealed class ProtectedUserRecord
    {
        public required V3UserCryptoRecord Record { get; init; }
        public required string ProtectedServerUserSecret { get; init; }
    }
}
