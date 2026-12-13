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
    private static readonly Meter Meter = new("CistaNAS.V5");
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
    private readonly IStorageProvider _storage;
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, Credit> _credits = new();
    private sealed record Credit(int Epoch, string Fingerprint, int Messages, long Bytes);
    private static readonly Counter<long> Reads = Meter.CreateCounter<long>("transport.key.reads");
    private static readonly Counter<long> Writes = Meter.CreateCounter<long>("transport.key.writes");
    private static readonly Counter<long> Reservations = Meter.CreateCounter<long>("transport.key.reservations");
    private static readonly Histogram<double> WriteMs = Meter.CreateHistogram<double>("transport.key.write", "ms");
    private readonly IDataProtector _protector;
    private readonly TimeProvider _clock;

    public V5GroupTransportKeyStore(
        IStorageProvider storage,
        IDataProtectionProvider dataProtectionProvider,
        IOptions<CistaNasOptions> options, TimeProvider? clock = null)
    {
        _clock = clock ?? TimeProvider.System;
        _storage = storage;
        _protector = dataProtectionProvider.CreateProtector(options.Value.V5.SecretProtectorPurpose);
    }

    public async Task<V5GroupTransportKey?> LoadAsync(string groupName, CancellationToken ct = default)
    {
        ValidateGroupName(groupName);
        Reads.Add(1);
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
            if (CanReserve(existing, _clock.GetUtcNow())) return existing;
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
            // The durable counters include unused credit on ALL nodes. Losing a process
            // discards its credit. Never reconstruct a credit from a stored counter.
            string fingerprint = Convert.ToHexString(SHA256.HashData(key.Key));
            if (!_credits.TryGetValue(groupName, out var credit) || credit.Epoch != key.Epoch
                || credit.Fingerprint != fingerprint || credit.Messages < 1 || credit.Bytes < bytes)
            {
                int count = Math.Min(16, V5Constants.MaxMessagesPerEpoch - 1 - key.Messages);
                long amount = Math.Min(Math.Max(16L * bytes, 1024 * 1024), V5Constants.MaxBytesPerEpoch - 1 - key.Bytes);
                await SaveAsync(groupName, key.Epoch, key.Key, ct, key.Created, key.Messages + count, key.Bytes + amount);
                credit = new Credit(key.Epoch, fingerprint, count, amount);
                Reservations.Add(1);
            }
            _credits[groupName] = credit with { Messages = credit.Messages - 1, Bytes = credit.Bytes - bytes };
            return key;
        }
        catch { key.Dispose(); throw; }
    }

    private async Task<V5GroupTransportKey> CreateLockedAsync(string groupName, int epoch, CancellationToken ct)
    {

        byte[] key = RandomNumberGenerator.GetBytes(V5Constants.KeySize);
        try
        {
            var created = new V5GroupTransportKey(groupName, epoch, key) { Created = _clock.GetUtcNow().ToUnixTimeSeconds() };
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
    {
        _credits.TryRemove(groupName, out _);
        return _storage.DeleteAsync(GroupPath(groupName), ct);
    }

    private const string RestoreMarker = "v5/recovery/state";
    private IDataProtector RecoveryProtector => _protector.CreateProtector("v5-restore-state");

    public async Task RequireRestoreCompleteAsync(string? restoreId, CancellationToken ct = default)
    {
        var marker = await _storage.ReadAsync(RestoreMarker, ct);
        if (marker is null && string.IsNullOrWhiteSpace(restoreId)) return;
        if (marker is null || !Guid.TryParse(restoreId, out var id) || id == Guid.Empty ||
            Encoding.UTF8.GetString(RecoveryProtector.Unprotect(marker)) != $"complete:{id:N}")
            throw new InvalidOperationException("v5 復元後の通信鍵更新が未完了です。");
    }

    // Offline only. All servers sharing this store must be stopped during restoration.
    public async Task RotateRestoredKeysAsync(Guid restoreId, ILogger logger, CancellationToken ct = default)
    {
        if (restoreId == Guid.Empty) throw new ArgumentException("復元 ID が必要です。");
        using var restoreLock = await _storage.AcquireLockAsync("v5/mutations/restore", ct);
        async Task Mark(string state)
        {
            using var body = new MemoryStream(RecoveryProtector.Protect(Encoding.UTF8.GetBytes($"{state}:{restoreId:N}")));
            await _storage.WriteAtomicAsync(RestoreMarker, body, ct);
        }
        int count = 0;
        logger.LogInformation("V5Restore {RestoreId} started", restoreId);
        try
        {
            await Mark("pending");
            foreach (string path in (await _storage.ListAsync("v5/groups/", ct)).Order(StringComparer.Ordinal))
            {
                if (!path.EndsWith(".json", StringComparison.Ordinal)) continue;
                var bytes = await _storage.ReadAsync(path, ct) ?? throw new InvalidDataException("Missing v5 key.");
                var record = JsonSerializer.Deserialize<ProtectedGroupTransportKeyRecord>(bytes, JsonOptions);
                if (record is null || GroupPath(record.GroupName) != path ||
                    !await RotateIfInitializedAsync(record.GroupName, ct))
                    throw new InvalidDataException("Invalid restored v5 key.");
                count++;
                logger.LogInformation("V5Restore {RestoreId} rotated {GroupHash}", restoreId, HashId(record.GroupName));
            }
            await Mark("complete");
            logger.LogInformation("V5Restore {RestoreId} completed, {Count} groups", restoreId, count);
        }
        catch (Exception error)
        {
            logger.LogError(error, "V5Restore {RestoreId} failed after {Count} groups", restoreId, count);
            throw;
        }
    }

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
            long started = Stopwatch.GetTimestamp();
            await _storage.WriteAtomicAsync(GroupPath(groupName), ms, ct);
            Writes.Add(1);
            WriteMs.Record(Stopwatch.GetElapsedTime(started).TotalMilliseconds);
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
