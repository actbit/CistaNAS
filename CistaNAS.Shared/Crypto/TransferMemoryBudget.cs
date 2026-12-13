namespace CistaNAS.Shared.Crypto;

// Reserve all units under one lock. Waiters never retain a partial reservation.
internal sealed class TransferMemoryBudget(int capacity)
{
    private readonly object _sync = new();
    private int _available = capacity;
    private TaskCompletionSource _changed = NewSignal();

    private static TaskCompletionSource NewSignal() =>
        new(TaskCreationOptions.RunContinuationsAsynchronously);

    public async Task<IDisposable> ReserveAsync(int units, CancellationToken ct)
    {
        if (units < 1 || units > capacity) throw new ArgumentOutOfRangeException(nameof(units));
        while (true)
        {
            Task changed;
            lock (_sync)
            {
                ct.ThrowIfCancellationRequested();
                if (_available >= units)
                {
                    var lease = new Lease(this, units);
                    _available -= units;
                    return lease;
                }
                changed = _changed.Task;
            }
            await changed.WaitAsync(ct).ConfigureAwait(false);
        }
    }

    private void Release(int units)
    {
        TaskCompletionSource signal;
        lock (_sync)
        {
            _available += units;
            signal = _changed;
            _changed = NewSignal();
        }
        signal.TrySetResult();
    }

    private sealed class Lease(TransferMemoryBudget owner, int units) : IDisposable
    {
        private int _released;
        public void Dispose()
        {
            if (Interlocked.Exchange(ref _released, 1) == 0) owner.Release(units);
        }
    }
}
