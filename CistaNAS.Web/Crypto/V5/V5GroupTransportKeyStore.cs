using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V5;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Storage;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Options;

namespace CistaNAS.Web.Crypto.V5;

public sealed class V5GroupTransportKey : IDisposable
{
    public string GroupName { get; }
    public int Epoch { get; }
    public byte[] Key { get; }

    public V5GroupTransportKey(string groupName, int epoch, byte[] key)
    {
        GroupName = groupName;
        Epoch = epoch;
        Key = key;
    }

    public void Dispose() => CryptographicOperations.ZeroMemory(Key);
}

/// <summary>
/// v5 の現在グループ通信鍵を保存する。S3上のE2EEデータやその鍵を変更するストアではない。
/// サーバーがHTTP上のCamelliaラッパーを外すための鍵だけをData Protectionで保護して保持する。
/// </summary>
public sealed class V5GroupTransportKeyStore
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
    private readonly IStorageProvider _storage;
    private readonly IDataProtector _protector;

    public V5GroupTransportKeyStore(
        IStorageProvider storage,
        IDataProtectionProvider dataProtectionProvider,
        IOptions<CistaNasOptions> options)
    {
        _storage = storage;
        _protector = dataProtectionProvider.CreateProtector(options.Value.V5.SecretProtectorPurpose);
    }

    public async Task<V5GroupTransportKey?> LoadAsync(string groupName, CancellationToken ct = default)
    {
        ValidateGroupName(groupName);
        byte[]? data = await _storage.ReadAsync(GroupPath(groupName), ct);
        if (data is null) return null;

        var record = JsonSerializer.Deserialize<ProtectedGroupTransportKeyRecord>(data, JsonOptions)
            ?? throw new InvalidDataException("v5 グループ通信鍵レコードを読み込めません。");
        if (record.CryptoFormatVersion != V5Constants.CryptoFormatVersion
            || !string.Equals(record.GroupName, groupName, StringComparison.Ordinal)
            || record.Epoch < 1
            || string.IsNullOrWhiteSpace(record.ProtectedKey))
            throw new InvalidDataException("v5 グループ通信鍵レコードの形式が不正です。");

        byte[] key = _protector.Unprotect(Convert.FromBase64String(record.ProtectedKey));
        try
        {
            V5Constants.ValidateKey(key, "group transport key");
            return new V5GroupTransportKey(groupName, record.Epoch, key);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(key);
            throw;
        }
    }

    internal Task<IDisposable> EnterAsync(string groupName, CancellationToken ct = default)
    {
        ValidateGroupName(groupName);
        return _storage.AcquireLockAsync(LockPath(groupName), ct);
    }

    public async Task<V5GroupTransportKey> EnsureAsync(string groupName, CancellationToken ct = default)
    {
        ValidateGroupName(groupName);
        using IDisposable mutationLock = await _storage.AcquireLockAsync(LockPath(groupName), ct);
        return await EnsureLockedAsync(groupName, ct);
    }

    internal async Task<V5GroupTransportKey> EnsureLockedAsync(string groupName, CancellationToken ct)
    {
        V5GroupTransportKey? existing = await LoadAsync(groupName, ct);
        if (existing is not null) return existing;

        byte[] key = RandomNumberGenerator.GetBytes(V5Constants.KeySize);
        try
        {
            await SaveAsync(groupName, 1, key, ct);
            return new V5GroupTransportKey(groupName, 1, key);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(key);
            throw;
        }
    }

    /// <summary>
    /// 既にv5を使用しているグループだけをローテーションする。
    /// 未使用グループに対しては鍵レコードを作らず、既存機能への副作用を避ける。
    /// </summary>
    public async Task<bool> RotateIfInitializedAsync(string groupName, CancellationToken ct = default)
    {
        ValidateGroupName(groupName);
        using IDisposable mutationLock = await _storage.AcquireLockAsync(LockPath(groupName), ct);
        return await RotateLockedAsync(groupName, ct);
    }

    internal async Task<bool> RotateLockedAsync(string groupName, CancellationToken ct = default)
    {
        V5GroupTransportKey? existing = await LoadAsync(groupName, ct);
        if (existing is null) return false;

        int nextEpoch = checked(existing.Epoch + 1);
        byte[] nextKey = RandomNumberGenerator.GetBytes(V5Constants.KeySize);
        try
        {
            await SaveAsync(groupName, nextEpoch, nextKey, ct);
            return true;
        }
        finally
        {
            existing.Dispose();
            CryptographicOperations.ZeroMemory(nextKey);
        }
    }

    public async Task DeleteAsync(string groupName, CancellationToken ct = default)
    {
        ValidateGroupName(groupName);
        using IDisposable mutationLock = await _storage.AcquireLockAsync(LockPath(groupName), ct);
        await DeleteLockedAsync(groupName, ct);
    }

    internal Task DeleteLockedAsync(string groupName, CancellationToken ct = default)
        => _storage.DeleteAsync(GroupPath(groupName), ct);

    private async Task SaveAsync(string groupName, int epoch, ReadOnlyMemory<byte> key, CancellationToken ct)
    {
        V5Constants.ValidateKey(key.Span, nameof(key));
        byte[] protectedKey = _protector.Protect(key.ToArray());
        try
        {
            var record = new ProtectedGroupTransportKeyRecord
            {
                CryptoFormatVersion = V5Constants.CryptoFormatVersion,
                GroupName = groupName,
                Epoch = epoch,
                ProtectedKey = Convert.ToBase64String(protectedKey),
            };
            using var ms = new MemoryStream();
            await JsonSerializer.SerializeAsync(ms, record, JsonOptions, ct);
            ms.Position = 0;
            await _storage.WriteAtomicAsync(GroupPath(groupName), ms, ct);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(protectedKey);
        }
    }

    private static void ValidateGroupName(string groupName)
    {
        ArgumentException.ThrowIfNullOrEmpty(groupName);
        if (groupName.Length > V5Constants.MaxGroupNameLength
            || groupName is "." or ".."
            || groupName.Any(char.IsControl)
            || groupName.Contains('/', StringComparison.Ordinal)
            || groupName.Contains('\\', StringComparison.Ordinal))
            throw new ArgumentException("グループ名が不正です。", nameof(groupName));
    }

    private static string GroupPath(string groupName) => $"v5/groups/{HashId(groupName)}.json";
    private static string LockPath(string groupName) => $"v5/mutations/group/{HashId(groupName)}";
    private static string HashId(string value)
        => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));

    private sealed class ProtectedGroupTransportKeyRecord
    {
        public int CryptoFormatVersion { get; init; }
        public string GroupName { get; init; } = "";
        public int Epoch { get; init; }
        public string ProtectedKey { get; init; } = "";
    }
}
