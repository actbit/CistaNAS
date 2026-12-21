using CistaNAS.Client.Api;

namespace CistaNAS.Mobile.Core.Services;

/// <summary>Owns the fixed HTTPS origin and credential associated with a single login.</summary>
internal sealed class V8EnrollmentSession : IDisposable
{
    private readonly ApiSession _session;
    private readonly long _version;
    private readonly CancellationTokenSource _lifetime = new();
    private int _disposed;

    internal V8EnrollmentSession(ApiSession session, Uri origin, string token, long version)
        : this(session, origin, version, new CistaNasV8SigningIdentityClient(origin, token)) { }

    internal V8EnrollmentSession(ApiSession session, Uri origin, long version, CistaNasV8SigningIdentityClient client)
    {
        _session = session;
        _version = version;
        Origin = origin;
        Cancellation = _lifetime.Token;
        Client = client;
        session.AuthenticationChanged += OnAuthenticationChanged;
    }

    internal Uri Origin { get; }
    internal CancellationToken Cancellation { get; }
    internal bool IsCurrent => !Cancellation.IsCancellationRequested && _session.AuthenticationVersion == _version;
    internal CistaNasV8SigningIdentityClient Client { get; }

    internal void EnsureCurrent()
    {
        if (!IsCurrent) throw new OperationCanceledException(Cancellation);
    }

    private void OnAuthenticationChanged()
    {
        if (!IsCurrent) Dispose();
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _session.AuthenticationChanged -= OnAuthenticationChanged;
        _lifetime.Cancel();
        Client.Dispose();
        _lifetime.Dispose();
    }
}
