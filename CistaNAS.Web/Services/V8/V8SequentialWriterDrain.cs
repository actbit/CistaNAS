namespace CistaNAS.Web.Services.V8;

/// <summary>In-process lifecycle fence for the private sequential writer.
/// A stopped instance cannot reopen; active requests retain a lease until
/// their complete DB/provider operation has returned. It is not a distributed
/// lock, proof of stopped external writers, or a paired backup certificate.</summary>
internal sealed class V8SequentialWriterDrain
{
    private readonly object _sync = new();
    private readonly TaskCompletionSource _drained = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private bool _stopped;
    private int _active;

    internal bool IsAccepting
    {
        get { lock (_sync) return !_stopped; }
    }

    internal IDisposable? TryEnter()
    {
        lock (_sync)
        {
            if (_stopped) return null;
            _active = checked(_active + 1);
            return new Lease(this);
        }
    }

    internal void StopAccepting()
    {
        lock (_sync)
        {
            _stopped = true;
            if (_active == 0) _drained.TrySetResult();
        }
    }

    internal Task StopAndDrainAsync(CancellationToken ct = default)
    {
        // Cancellation abandons only this wait, never reopens admission or
        // pretends that in-flight provider I/O has completed.
        StopAccepting();
        return _drained.Task.WaitAsync(ct);
    }

    private void Leave()
    {
        lock (_sync)
        {
            _active--;
            if (_stopped && _active == 0) _drained.TrySetResult();
        }
    }

    private sealed class Lease(V8SequentialWriterDrain owner) : IDisposable
    {
        private V8SequentialWriterDrain? _owner = owner;
        public void Dispose() => Interlocked.Exchange(ref _owner, null)?.Leave();
    }
}
