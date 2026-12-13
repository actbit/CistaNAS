using CistaNAS.Web.Configuration;
using CistaNAS.Shared.Crypto.V5;
using Microsoft.Extensions.Options;

namespace CistaNAS.Web.Crypto.V5;

public sealed class V5TransferAdmission
{
    private readonly SemaphoreSlim _slots;
    private readonly object _memorySync = new();
    private readonly int _memoryCapacityUnits;
    private int _availableMemoryUnits;
    private TaskCompletionSource<bool> _memoryChanged = NewMemorySignal();
    private readonly Dictionary<string, int> _users = new(StringComparer.Ordinal);
    private readonly int _perUser;
    private readonly TimeSpan _wait;
    public TimeSpan Timeout { get; }

    // One request can retain the wire envelope, the decrypted inner chunk, and
    // the E2EE service's chunk copy at the same time. Reserve for all three.
    public static int MaxTransferMemoryBytes => checked(V5Constants.MaxEnvelopeLength * 3);

    public V5TransferAdmission(IOptions<CistaNasOptions> options)
    {
        var config = options.Value.V5;
        if (config.MaxConcurrentTransfers is < 1 or > 64 || config.MaxTransferMemoryMiB is < 256 or > 16384
            || config.TransferWaitSeconds is < 1 or > 300
            || config.TransferTimeoutSeconds is < 1 or > 3600)
            throw new InvalidOperationException("v5 の同時転送数、メモリ予算、またはタイムアウトが不正です。");
        _slots = new(config.MaxConcurrentTransfers, config.MaxConcurrentTransfers);
        _memoryCapacityUnits = checked(config.MaxTransferMemoryMiB);
        _availableMemoryUnits = _memoryCapacityUnits;
        _perUser = Math.Max(1, config.MaxConcurrentTransfers - 1);
        _wait = TimeSpan.FromSeconds(config.TransferWaitSeconds);
        Timeout = TimeSpan.FromSeconds(config.TransferTimeoutSeconds);
    }

    public async Task<IDisposable?> EnterAsync(string user, CancellationToken ct)
        => await EnterAsync(user, MaxTransferMemoryBytes, ct).ConfigureAwait(false);

    public async Task<IDisposable?> EnterAsync(string user, long bytes, CancellationToken ct)
    {
        if (bytes < 1) throw new ArgumentOutOfRangeException(nameof(bytes));
        long requestedUnits = bytes / (1024 * 1024) + (bytes % (1024 * 1024) == 0 ? 0 : 1);
        if (requestedUnits > _memoryCapacityUnits) return null;
        int units = checked((int)requestedUnits);
        if (units < 1) units = 1;

        lock (_users)
        {
            int active = _users.GetValueOrDefault(user);
            if (active >= _perUser) return null;
            _users[user] = active + 1;
        }
        bool entered = false;
        bool transferred = false;
        bool memoryAcquired = false;
        try
        {
            entered = await _slots.WaitAsync(_wait, ct);
            if (!entered) return null;
            if (!await AcquireMemoryAsync(units, ct)) return null;
            memoryAcquired = true;
            transferred = true;
            return new Slot(this, user, units);
        }
        finally
        {
            if (!transferred)
            {
                if (memoryAcquired) ReleaseMemory(units);
                if (entered) _slots.Release();
                Remove(user);
            }
        }
    }

    public static int EstimateUploadMemory(long transportLength)
    {
        if (transportLength < 1) return MaxTransferMemoryBytes;
        if (transportLength > MaxTransferMemoryBytes / 3) return MaxTransferMemoryBytes;
        return checked((int)(transportLength * 3));
    }

    private void Remove(string user)
    {
        lock (_users)
            if (--_users[user] == 0) _users.Remove(user);
    }

    private async Task<bool> AcquireMemoryAsync(int units, CancellationToken ct)
    {
        while (true)
        {
            Task waitTask;
            lock (_memorySync)
            {
                if (_availableMemoryUnits >= units)
                {
                    _availableMemoryUnits -= units;
                    return true;
                }
                waitTask = _memoryChanged.Task;
            }

            try { await waitTask.WaitAsync(_wait, ct).ConfigureAwait(false); }
            catch (TimeoutException) { return false; }
        }
    }

    private void ReleaseMemory(int units)
    {
        TaskCompletionSource<bool> signal;
        lock (_memorySync)
        {
            _availableMemoryUnits = checked(_availableMemoryUnits + units);
            signal = _memoryChanged;
            _memoryChanged = NewMemorySignal();
        }
        signal.TrySetResult(true);
    }

    private static TaskCompletionSource<bool> NewMemorySignal()
        => new(TaskCreationOptions.RunContinuationsAsynchronously);

    private sealed class Slot(V5TransferAdmission owner, string user, int units) : IDisposable
    {
        private int _released;
        public void Dispose()
        {
            if (Interlocked.Exchange(ref _released, 1) != 0) return;
            owner.Remove(user);
            owner.ReleaseMemory(units);
            owner._slots.Release();
        }
    }
}
