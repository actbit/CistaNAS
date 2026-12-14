using System.Net;

namespace CistaNAS.Fuse;

/// <summary>Translates a rejected authenticated mount request into a filesystem permission error.</summary>
internal sealed class MountAuthorizationHandler(HttpMessageHandler inner, Action<string> report)
    : DelegatingHandler(inner)
{
    internal const string SessionRejected =
        "CistaNAS authentication expired or is no longer valid. Unmount and run cistanas-fuse again to sign in.";

    private bool _mounted;
    private int _reported;

    // Leave login and unlock errors to the existing API client.
    public void BeginMountedRequests() => Volatile.Write(ref _mounted, true);

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        var response = await base.SendAsync(request, ct);
        if (!Volatile.Read(ref _mounted) || response.StatusCode != HttpStatusCode.Unauthorized)
            return response;

        response.Dispose();
        if (Interlocked.Exchange(ref _reported, 1) == 0)
            report(SessionRejected);
        // The Linux FUSE callbacks map this to EACCES, not a generic disk I/O error.
        throw new UnauthorizedAccessException(SessionRejected);
    }
}
