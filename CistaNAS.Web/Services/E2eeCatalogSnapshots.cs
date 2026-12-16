using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace CistaNAS.Web.Services;

internal sealed record E2eeCatalogSnapshot(long Revision, string Sha256, byte[] Json)
{
    internal static E2eeCatalogSnapshot Create(long revision, byte[] json)
        => new(revision, Convert.ToHexString(SHA256.HashData(json)), json);

    internal bool HasValidHash()
        => Revision >= 0 && string.Equals(Sha256, Convert.ToHexString(SHA256.HashData(Json)), StringComparison.Ordinal);
}

internal interface IE2eeCatalogSnapshotCache
{
    ValueTask<E2eeCatalogSnapshot?> GetAsync(string key, CancellationToken ct);
    ValueTask StoreAsync(string key, E2eeCatalogSnapshot snapshot, bool committed, CancellationToken ct);
    ValueTask RemoveAsync(string key, CancellationToken ct);
}

internal sealed class MemoryE2eeCatalogSnapshotCache(
    int maxEntries, long maxBytes, TimeSpan ttl, TimeProvider clock) : IE2eeCatalogSnapshotCache
{
    private sealed record Slot(string Key, E2eeCatalogSnapshot Snapshot, long Timestamp, long Weight);
    private readonly object _gate = new();
    private readonly Dictionary<string, LinkedListNode<Slot>> _index = new(StringComparer.Ordinal);
    private readonly LinkedList<Slot> _lru = new();
    private long _size;

    public ValueTask<E2eeCatalogSnapshot?> GetAsync(string key, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        lock (_gate)
        {
            if (!_index.TryGetValue(key, out var node)) return ValueTask.FromResult<E2eeCatalogSnapshot?>(null);
            if (clock.GetElapsedTime(node.Value.Timestamp) >= ttl)
            {
                Remove(node);
                return ValueTask.FromResult<E2eeCatalogSnapshot?>(null);
            }
            _lru.Remove(node);
            _lru.AddFirst(node);
            return ValueTask.FromResult<E2eeCatalogSnapshot?>(node.Value.Snapshot.Json.Length == 0 ? null : node.Value.Snapshot);
        }
    }

    public ValueTask StoreAsync(string key, E2eeCatalogSnapshot snapshot, bool committed, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        long weight = snapshot.Json.LongLength + key.Length * sizeof(char) + snapshot.Sha256.Length * sizeof(char) + 256;
        lock (_gate)
        {
            if (_index.TryGetValue(key, out var previous))
            {
                if (clock.GetElapsedTime(previous.Value.Timestamp) >= ttl) Remove(previous);
                else
                {
                    var old = previous.Value.Snapshot;
                    if (old.Revision > snapshot.Revision) return ValueTask.CompletedTask;
                    if (old.Revision == snapshot.Revision)
                    {
                        // An equal version with a different hash is ambiguous. Evict and go
                        // back to storage instead of trusting either snapshot.
                        if (!string.Equals(old.Sha256, snapshot.Sha256, StringComparison.Ordinal))
                        {
                            Remove(previous);
                            if (!committed) return ValueTask.CompletedTask;
                            snapshot = snapshot with { Json = [] };
                            weight = key.Length * sizeof(char) + snapshot.Sha256.Length * sizeof(char) + 256;
                        }
                        else if (old.Json.Length != 0 || snapshot.Json.Length == 0)
                        {
                            return ValueTask.CompletedTask;
                        }
                    }
                    if (previous.List is not null) Remove(previous);
                }
            }

            if (weight > maxBytes) return ValueTask.CompletedTask;
            while (_index.Count >= maxEntries || _size + weight > maxBytes)
                Remove(_lru.Last!);
            var node = _lru.AddFirst(new Slot(key, snapshot, clock.GetTimestamp(), weight));
            _index.Add(key, node);
            _size += weight;
        }
        return ValueTask.CompletedTask;
    }

    public ValueTask RemoveAsync(string key, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        lock (_gate)
            if (_index.TryGetValue(key, out var node)) Remove(node);
        return ValueTask.CompletedTask;
    }

    private void Remove(LinkedListNode<Slot> node)
    {
        _index.Remove(node.Value.Key);
        _lru.Remove(node);
        _size -= node.Value.Weight;
    }
}

/// <summary>Optional advisory listing cache. Reads requiring current authorization or content use storage.</summary>
public sealed class E2eeCatalogSnapshots
{
    private readonly IE2eeCatalogSnapshotCache _cache;
    private readonly TimeSpan _ttl;
    private readonly int _maxEntries;
    private readonly TimeProvider _clock;
    private readonly int _maxEntryBytes;
    private readonly ILogger<E2eeCatalogSnapshots> _logger;
    private readonly object _gate = new();
    private readonly Dictionary<string, Flight> _flights = new(StringComparer.Ordinal);
    private long _publishSequence;

    private sealed class Flight
    {
        public TaskCompletionSource<E2eeCatalogSnapshot> Result { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
        public SemaphoreSlim PublishGate { get; } = new(1);
    }

    internal E2eeCatalogSnapshots(IE2eeCatalogSnapshotCache cache, TimeSpan ttl,
        int maxEntries, TimeProvider clock, ILogger<E2eeCatalogSnapshots> logger, int maxEntryBytes = 1024 * 1024)
    {
        (_cache, _ttl, _maxEntries, _clock, _logger, _maxEntryBytes) = (cache, ttl, maxEntries, clock, logger, maxEntryBytes);
    }

    internal static string CacheKey(string storageIdentity, string volumeName, string volumeId)
        => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(
            JsonSerializer.Serialize(new[] { storageIdentity, volumeName, volumeId }))));

    internal async Task<E2eeCatalogSnapshot> ReadAsync(string key,
        Func<CancellationToken, Task<E2eeCatalogSnapshot>> source, Func<E2eeCatalogSnapshot, bool> validate,
        CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        long observed = Volatile.Read(ref _publishSequence);
        E2eeCatalogSnapshot? cached = await LookupAsync(key, ct);
        if (cached is not null)
        {
            if (cached.HasValidHash() && validate(cached)) return cached;
            // Never trust another index that points at invalid cached data.
            using var evict = new CancellationTokenSource(TimeSpan.FromMilliseconds(250));
            try { await _cache.RemoveAsync(key, evict.Token); }
            catch (Exception ex) { _logger.LogDebug("Catalog cache eviction failed ({ErrorType}).", ex.GetType().Name); }
        }

        Flight? flight;
        bool start = false;
        lock (_gate)
        {
            if (!_flights.TryGetValue(key, out flight) && _flights.Count < _maxEntries)
            {
                flight = new Flight();
                _flights.Add(key, flight);
                start = true;
            }
        }
        if (flight is null)
            return await LookupAfterLocalPublishAsync(key, observed, validate, ct) ?? await source(ct);
        if (start) _ = FillAsync(key, observed, source, validate, flight);
        return await flight.Result.Task.WaitAsync(ct);
    }

    private async ValueTask<E2eeCatalogSnapshot?> LookupAsync(string key, CancellationToken ct)
    {
        using var lookup = CancellationTokenSource.CreateLinkedTokenSource(ct);
        lookup.CancelAfter(TimeSpan.FromMilliseconds(250));
        E2eeCatalogSnapshot? cached = null;
        try { cached = await _cache.GetAsync(key, lookup.Token); }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            _logger.LogDebug("Catalog cache lookup failed ({ErrorType}); reading shared storage.", ex.GetType().Name);
        }
        ct.ThrowIfCancellationRequested();
        return cached;
    }

    private async ValueTask<E2eeCatalogSnapshot?> LookupAfterLocalPublishAsync(string key, long observed,
        Func<E2eeCatalogSnapshot, bool> validate, CancellationToken ct)
    {
        // A cache miss may have been observed before a write published its
        // snapshot, then delivered after the old flight was detached. Recheck
        // only if a local publication actually overlapped the lookup.
        if (observed == Volatile.Read(ref _publishSequence)) return null;
        var cached = await LookupAsync(key, ct);
        return cached is not null && cached.HasValidHash() && validate(cached) ? cached : null;
    }

    private async Task FillAsync(string key, long observed, Func<CancellationToken, Task<E2eeCatalogSnapshot>> source,
        Func<E2eeCatalogSnapshot, bool> validate, Flight flight)
    {
        long started = _clock.GetTimestamp();
        try
        {
            using var readDeadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            var committed = await LookupAfterLocalPublishAsync(key, observed, validate, readDeadline.Token);
            if (committed is not null)
            {
                flight.Result.TrySetResult(committed);
                return;
            }
            E2eeCatalogSnapshot snapshot = await source(readDeadline.Token);
            await flight.PublishGate.WaitAsync();
            try
            {
                bool current;
                lock (_gate) current = _flights.TryGetValue(key, out var owner) && ReferenceEquals(owner, flight);
                // Never put back a read started before a local commit, or retain a slow result
                // long enough to outlive a newer cache entry on another node.
                if (current && snapshot.Json.Length <= _maxEntryBytes && _clock.GetElapsedTime(started) < _ttl)
                    await StoreBestEffortAsync(key, snapshot, false);
            }
            finally { flight.PublishGate.Release(); }
            flight.Result.TrySetResult(snapshot);
        }
        catch (Exception ex)
        {
            flight.Result.TrySetException(ex);
            _ = flight.Result.Task.Exception; // A shared read can finish after all callers cancel.
        }
        finally
        {
            lock (_gate)
                if (_flights.TryGetValue(key, out var owner) && ReferenceEquals(owner, flight))
                    _flights.Remove(key);
        }
    }

    internal ValueTask CommittedAsync(string key, long revision, ReadOnlyMemory<byte> serialized)
    {
        if (serialized.Length <= _maxEntryBytes)
            return CommittedAsync(key, E2eeCatalogSnapshot.Create(revision, serialized.ToArray()));
        // Commit a version/hash tombstone for an oversized snapshot without cloning its contents.
        var digest = Convert.ToHexString(SHA256.HashData(serialized.Span));
        return CommittedAsync(key, new E2eeCatalogSnapshot(revision, digest, []));
    }

    internal async ValueTask CommittedAsync(string key, E2eeCatalogSnapshot snapshot)
    {
        Flight? pending;
        lock (_gate) _flights.Remove(key, out pending);
        if (pending is not null) await pending.PublishGate.WaitAsync();
        try
        {
            await StoreBestEffortAsync(key, snapshot, true);
            Interlocked.Increment(ref _publishSequence);
        }
        finally { pending?.PublishGate.Release(); }
    }

    private async ValueTask StoreBestEffortAsync(string key, E2eeCatalogSnapshot snapshot, bool committed)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromMilliseconds(250));
        try { await _cache.StoreAsync(key, snapshot, committed, deadline.Token); }
        catch (Exception ex)
        {
            _logger.LogDebug("Catalog cache refresh failed ({ErrorType}); shared storage remains authoritative.", ex.GetType().Name);
        }
    }
}
