using CistaNAS.Web.Configuration;
using Microsoft.Extensions.Options;

namespace CistaNAS.Web.Crypto.V6;

public sealed class V6TransferAdmission
{
    private readonly SemaphoreSlim _slots;
    private readonly Dictionary<string, int> _users = new(StringComparer.Ordinal);
    private readonly int _perUser;
    private readonly TimeSpan _wait;
    public TimeSpan Timeout { get; }

    public V6TransferAdmission(IOptions<CistaNasOptions> options)
    {
        var config = options.Value.V6;
        if (config.MaxConcurrentTransfers is < 1 or > 64 || config.TransferWaitSeconds is < 1 or > 300
            || config.TransferTimeoutSeconds is < 1 or > 3600)
            throw new InvalidOperationException("v6 の同時転送数またはタイムアウトが不正です。");
        _slots = new(config.MaxConcurrentTransfers, config.MaxConcurrentTransfers);
        _perUser = Math.Max(1, config.MaxConcurrentTransfers - 1);
        _wait = TimeSpan.FromSeconds(config.TransferWaitSeconds);
        Timeout = TimeSpan.FromSeconds(config.TransferTimeoutSeconds);
    }

    public async Task<IDisposable?> EnterAsync(string user, CancellationToken ct)
    {
        lock (_users)
        {
            int active = _users.GetValueOrDefault(user);
            if (active >= _perUser) return null;
            _users[user] = active + 1;
        }
        bool entered = false;
        try
        {
            entered = await _slots.WaitAsync(_wait, ct);
            return entered ? new Slot(this, user) : null;
        }
        finally
        {
            if (!entered) Remove(user);
        }
    }

    private void Remove(string user)
    {
        lock (_users)
            if (--_users[user] == 0) _users.Remove(user);
    }

    private sealed class Slot(V6TransferAdmission owner, string user) : IDisposable
    {
        private int _released;
        public void Dispose()
        {
            if (Interlocked.Exchange(ref _released, 1) != 0) return;
            owner.Remove(user);
            owner._slots.Release();
        }
    }
}

