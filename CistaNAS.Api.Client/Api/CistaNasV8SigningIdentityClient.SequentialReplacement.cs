using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Client.Api;

public sealed partial class CistaNasV8SigningIdentityClient
{
    // Dormant owner-only adapter. No UI, startup discovery, ordinary filesystem
    // route, receiver access, or legacy write fallback is wired to this protocol.
    internal async Task<V8PinnedReadScope> ReplacePrivateSequentialOwnerFileAsync(
        V8OwnerVolumesSession login, V8PinnedReadScope exactTarget, Guid operationId,
        long length, Stream plaintext, byte[] groupKey, ReadOnlyMemory<byte> communicationPassphrase,
        CancellationToken loginLifetime, CancellationToken ct = default)
    {
        RequireOwnerVolumesSession(login);
        if (!loginLifetime.CanBeCanceled || exactTarget?.File.DeploymentId != login.DeploymentId)
            throw new ArgumentException("The exact replacement must belong to this live owner login.", nameof(exactTarget));

        using var linked = CancellationTokenSource.CreateLinkedTokenSource(loginLifetime, ct);
        return await V8SequentialReplacementHttp.ReplaceAsync(exactTarget, operationId, length,
            plaintext, groupKey, login.Pin, communicationPassphrase, login.SigningSalt, login.SigningDerivationVersion,
            async (message, requestCt) =>
            {
                linked.Token.ThrowIfCancellationRequested();
                RequireOwnerVolumesSession(login);
                Uri uri = message.RequestUri ?? throw new InvalidDataException("Missing sequential endpoint.");
                if (uri.IsAbsoluteUri || !uri.OriginalString.StartsWith(V8SequentialReplacementHttp.Route + "/", StringComparison.Ordinal))
                    throw new InvalidDataException("The private sequential transport cannot leave its own API.");
                using var authorized = CreateRequest(message.Method, uri.OriginalString);
                message.RequestUri = authorized.RequestUri;
                message.Headers.Authorization = authorized.Headers.Authorization;
                message.Headers.CacheControl = authorized.Headers.CacheControl;
                foreach (var format in authorized.Headers.Accept) message.Headers.Accept.Add(format);
                return await _http.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, requestCt).ConfigureAwait(false);
            }, linked.Token).ConfigureAwait(false);
    }
}
