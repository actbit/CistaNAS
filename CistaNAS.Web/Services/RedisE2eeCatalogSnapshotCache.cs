using System.Globalization;
using StackExchange.Redis;

namespace CistaNAS.Web.Services;

internal sealed class RedisE2eeCatalogSnapshotCache(
    string connectionString,
    string keyPrefix,
    TimeSpan ttl,
    int maxEntryBytes,
    ILogger<RedisE2eeCatalogSnapshotCache> logger) : IE2eeCatalogSnapshotCache, IAsyncDisposable
{
    private const string ReadScript = """
        if redis.call('HSTRLEN', KEYS[1], 'json') > tonumber(ARGV[1]) then return nil end
        return redis.call('HMGET', KEYS[1], 'rev', 'sha', 'json')
        """;

    // A revision is an unsigned, canonical decimal string, not a Lua double.
    // Cache fills cannot replace a newer snapshot or resolve an equal-revision hash conflict.
    private const string StoreScript = """
        local old = redis.call('HMGET', KEYS[1], 'rev', 'sha')
        local rev = ARGV[1]
        if old[1] then
            if #old[1] > #rev or (#old[1] == #rev and old[1] > rev) then return 0 end
            if old[1] == rev then
                if old[2] ~= ARGV[2] then
                    if ARGV[5] == '' then return 0 end
                    -- An authoritative equal-revision conflict must not keep serving the old value.
                    ARGV[3] = ''
                elseif ARGV[5] == '' and redis.call('HEXISTS', KEYS[1], 'json') == 1 then
                    return 1
                end
            end
        end
        redis.call('HSET', KEYS[1], 'rev', rev, 'sha', ARGV[2])
        if ARGV[3] == '' then
            redis.call('HDEL', KEYS[1], 'json')
        else
            redis.call('HSET', KEYS[1], 'json', ARGV[3])
        end
        redis.call('PEXPIRE', KEYS[1], ARGV[4])
        if ARGV[5] ~= '' then
            redis.pcall('PUBLISH', ARGV[5], rev .. ':' .. ARGV[2])
        end
        return 1
        """;

    private readonly Lazy<Task<ConnectionMultiplexer>> _connection = new(() =>
    {
        var options = ConfigurationOptions.Parse(connectionString);
        options.AbortOnConnectFail = false;
        options.BacklogPolicy = BacklogPolicy.FailFast;
        options.ConnectTimeout = 1000;
        options.ConnectRetry = 0;
        options.AsyncTimeout = 1000;
        return ConnectionMultiplexer.ConnectAsync(options);
    });

    private RedisKey SnapshotKey(string key) => keyPrefix + ":catalog:snapshot:" + key;

    private async ValueTask<IDatabase?> TryGetDatabaseAsync(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var connection = await _connection.Value.WaitAsync(TimeSpan.FromSeconds(1), ct);
        return connection.IsConnected ? connection.GetDatabase() : null;
    }

    public async ValueTask<E2eeCatalogSnapshot?> GetAsync(string key, CancellationToken ct)
    {
        try
        {
            var db = await TryGetDatabaseAsync(ct);
            if (db is null)
                return null;

            var result = await db.ScriptEvaluateAsync(ReadScript, [SnapshotKey(key)], [maxEntryBytes]).WaitAsync(ct);
            var fields = (RedisResult[]?)result;
            if (fields is not { Length: 3 }
                || !long.TryParse((string?)fields[0], NumberStyles.None, CultureInfo.InvariantCulture, out var revision)
                || (string?)fields[1] is not { Length: 64 } sha256
                || (byte[]?)fields[2] is not { Length: > 0 } json
                || json.Length > maxEntryBytes)
                return null;

            return new E2eeCatalogSnapshot(revision, sha256, json);
        }
        catch (Exception error) when (IsCacheFailure(error))
        {
            logger.LogDebug("Redis catalog read unavailable ({FailureType}); using canonical storage.", error.GetType().Name);
            return null;
        }
    }

    public async ValueTask StoreAsync(string key, E2eeCatalogSnapshot snapshot, bool committed, CancellationToken ct)
    {
        if (snapshot.Revision < 0 || snapshot.Sha256.Length != 64 || (!committed && snapshot.Json.Length == 0)
            || (!committed && snapshot.Json.Length > maxEntryBytes) || ttl <= TimeSpan.Zero)
            return;

        try
        {
            var db = await TryGetDatabaseAsync(ct);
            if (db is null)
                return;

            await db.ScriptEvaluateAsync(StoreScript, [SnapshotKey(key)],
                [
                    snapshot.Revision.ToString(CultureInfo.InvariantCulture),
                    snapshot.Sha256,
                    snapshot.Json.Length > maxEntryBytes ? RedisValue.EmptyString : (RedisValue)snapshot.Json,
                    Math.Max(1L, (long)ttl.TotalMilliseconds),
                    committed ? keyPrefix + ":catalog:commit:" + key : ""
                ]).WaitAsync(ct);
        }
        catch (Exception error) when (IsCacheFailure(error))
        {
            logger.LogDebug("Redis catalog write unavailable ({FailureType}); canonical storage is unchanged.", error.GetType().Name);
        }
    }

    public async ValueTask RemoveAsync(string key, CancellationToken ct)
    {
        try
        {
            var db = await TryGetDatabaseAsync(ct);
            if (db is not null)
                await db.KeyDeleteAsync(SnapshotKey(key)).WaitAsync(ct);
        }
        catch (Exception error) when (IsCacheFailure(error))
        {
            logger.LogDebug("Redis catalog removal unavailable ({FailureType}); stale entries expire.", error.GetType().Name);
        }
    }

    private static bool IsCacheFailure(Exception error) =>
        error is RedisException or TimeoutException or ArgumentException or FormatException or ObjectDisposedException;

    public async ValueTask DisposeAsync()
    {
        if (!_connection.IsValueCreated)
            return;

        try
        {
            var connection = await _connection.Value;
            await connection.DisposeAsync();
        }
        catch (Exception error) when (IsCacheFailure(error))
        {
            // Redis was optional and failed before there was anything to dispose.
        }
    }
}
