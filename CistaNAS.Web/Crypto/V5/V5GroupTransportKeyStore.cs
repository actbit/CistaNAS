using System.Diagnostics;
using System.Diagnostics.Metrics;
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
    internal long Created { get; init; } = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    internal int Messages { get; init; }
    internal long Bytes { get; init; }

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

        if (record.Messages is < 0 or > V5Constants.MaxMessagesPerEpoch ||
            record.Bytes is < 0 or > V5Constants.MaxBytesPerEpoch || record.Created < 0)
            throw new InvalidDataException("Invalid v5 key counters.");
        var protector = record.Created == 0 ? _protector : RecordProtector(record);
        byte[] key = protector.Unprotect(Convert.FromBase64String(record.ProtectedKey));
        try
        {
            V5Constants.ValidateKey(key, "group transport key");
            return new V5GroupTransportKey(groupName, record.Epoch, key)
            { Created = record.Created, Messages = record.Messages, Bytes = record.Bytes };
        }
        catch
        {
            CryptographicOperations.ZeroMemory(key);
            throw;
        }
    }

    private static readonly Meter Meter = new("CistaNAS.V5");
    private static readonly Histogram<double> Wait = Meter.CreateHistogram<double>("group.lock.wait", "ms");
    private static readonly Histogram<double> Held = Meter.CreateHistogram<double>("group.lock.held", "ms");

    private sealed class Guard(IDisposable inner, long acquired) : IDisposable
    {
        public void Dispose()
        {
            inner.Dispose();
            Held.Record(Stopwatch.GetElapsedTime(acquired).TotalMilliseconds);
        }
    }

    internal async Task<IDisposable> EnterAsync(string groupName, CancellationToken ct = default)
    {
        ValidateGroupName(groupName);
        long started = Stopwatch.GetTimestamp();
        var handle = await _storage.AcquireLockAsync(LockPath(groupName), ct);
        long acquired = Stopwatch.GetTimestamp();
        Wait.Record(Stopwatch.GetElapsedTime(started, acquired).TotalMilliseconds);
        return new Guard(handle, acquired);
    }

    public async Task<V5GroupTransportKey> EnsureAsync(string groupName, CancellationToken ct = default)
    {
        ValidateGroupName(groupName);
        using IDisposable mutationLock = await EnterAsync(groupName, ct);
        return await EnsureLockedAsync(groupName, ct);
    }

    internal async Task<V5GroupTransportKey> EnsureLockedAsync(string groupName, CancellationToken ct)
    {
        V5GroupTransportKey? existing = await LoadAsync(groupName, ct);
        if (existing is not null)
        {
            if (CanReserve(existing, DateTimeOffset.UtcNow)) return existing;
            existing.Dispose();
            return await CreateLockedAsync(groupName, checked(existing.Epoch + 1), ct);
        }
        return await CreateLockedAsync(groupName, 1, ct);
    }

    internal static bool CanReserve(V5GroupTransportKey key, DateTimeOffset now)
    {
        long age = now.ToUnixTimeSeconds() - key.Created;
        return key.Created > 0 && age >= 0 && age < V5Constants.MaxKeyAge.TotalSeconds
            && key.Messages < V5Constants.MaxMessagesPerEpoch - 1
            && key.Bytes < V5Constants.MaxBytesPerEpoch - V5Constants.MaxEnvelopeLength;
    }

    // Persist the debit before using the epoch. Cancellation never refunds a reservation.
    internal async Task<V5GroupTransportKey> ReserveLockedAsync(string groupName, int bytes, CancellationToken ct)
    {
        if (bytes is < 1 or > V5Constants.MaxEnvelopeLength) throw new ArgumentOutOfRangeException(nameof(bytes));
        var key = await EnsureLockedAsync(groupName, ct);
        try
        {
            await SaveAsync(groupName, key.Epoch, key.Key, ct, key.Created, key.Messages + 1, key.Bytes + bytes);
            return key;
        }
        catch { key.Dispose(); throw; }
    }

    private async Task<V5GroupTransportKey> CreateLockedAsync(string groupName, int epoch, CancellationToken ct)
    {

        byte[] key = RandomNumberGenerator.GetBytes(V5Constants.KeySize);
        try
        {
            var created = new V5GroupTransportKey(groupName, epoch, key);
            await SaveAsync(groupName, epoch, key, ct, created.Created);
            return created;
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
        using IDisposable mutationLock = await EnterAsync(groupName, ct);
        return await RotateLockedAsync(groupName, ct);
    }

    internal async Task<bool> RotateLockedAsync(string groupName, CancellationToken ct = default)
    {
        using var existing = await LoadAsync(groupName, ct);
        if (existing is null) return false;
        using var rotated = await CreateLockedAsync(groupName, checked(existing.Epoch + 1), ct);
        return true;
    }

    public async Task DeleteAsync(string groupName, CancellationToken ct = default)
    {
        ValidateGroupName(groupName);
        using IDisposable mutationLock = await EnterAsync(groupName, ct);
        await DeleteLockedAsync(groupName, ct);
    }

    internal Task DeleteLockedAsync(string groupName, CancellationToken ct = default)
        => _storage.DeleteAsync(GroupPath(groupName), ct);

    private IDataProtector RecordProtector(ProtectedGroupTransportKeyRecord record)
        => _protector.CreateProtector(FormattableString.Invariant(
            $"v5/{HashId(record.GroupName)}/{record.Epoch}/{record.Created}/{record.Messages}/{record.Bytes}"));

    private async Task SaveAsync(string groupName, int epoch, byte[] key, CancellationToken ct,
        long created, int messages = 0, long bytes = 0)
    {
        V5Constants.ValidateKey(key, nameof(key));
        var record = new ProtectedGroupTransportKeyRecord
        {
            CryptoFormatVersion = V5Constants.CryptoFormatVersion,
            GroupName = groupName, Epoch = epoch, Created = created, Messages = messages, Bytes = bytes
        };
        byte[] protectedKey = RecordProtector(record).Protect(key);
        try
        {
            record.ProtectedKey = Convert.ToBase64String(protectedKey);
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
        public long Created { get; init; }
        public int Messages { get; init; }
        public long Bytes { get; init; }
        public string ProtectedKey { get; set; } = "";
    }
}
