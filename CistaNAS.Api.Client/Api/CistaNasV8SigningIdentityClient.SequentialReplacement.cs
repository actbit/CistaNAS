using System.Net;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Client.Api;

public sealed partial class CistaNasV8SigningIdentityClient
{
    /// <summary>Probe only the numeric-loopback bound named writer. This
    /// returns a hint that the caller must independently match to its signed
    /// path/generation before opening a write handle. Absence preserves the
    /// old bounded writer; a stopped or invalid response fails closed.</summary>
    internal async Task<V8PinnedReadScope?> ReadPrivateNamedSequentialCapabilityAsync(
        V8OwnerVolumesSession login, Guid volumeId, CancellationToken ct = default)
        => (await ReadPrivateNamedSequentialWriteCapabilityAsync(login, volumeId, ct).ConfigureAwait(false))?.Target;

    internal async Task<V8PrivateSequentialCapability?> ReadPrivateNamedSequentialWriteCapabilityAsync(
        V8OwnerVolumesSession login, Guid volumeId, CancellationToken ct = default, V8FileDekContext? fileScope = null)
    {
        RequireOwnerVolumesSession(login);
        var expected = GetExpectedOwnerScope(login, volumeId);
        if (!IsNumericLoopbackSession) return null;
        if (fileScope is not null && (fileScope.DeploymentId != expected.DeploymentId || fileScope.VolumeId != expected.VolumeId
            || fileScope.KeyEpoch != expected.KeyEpoch || fileScope.FileId == Guid.Empty))
            throw new ArgumentException("The scoped sequential bootstrap file is outside the selected owner volume.");
        string prefix = fileScope is null ? "" : V8PrivateDifferentialHttp.FilePath(fileScope.FileId);
        using var deadline = ReceiverDeadline(ct);
        using var request = CreateRequest(HttpMethod.Get,
            V8SequentialReplacementHttp.Route + prefix + $"/capability?volume={volumeId:D}");
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead,
            deadline.Token).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.NotFound
            || response.StatusCode == HttpStatusCode.OK && response.Content.Headers.ContentType?.MediaType == "text/html")
            return null;
        if (response.StatusCode == HttpStatusCode.ServiceUnavailable)
            throw new InvalidOperationException("The private V8 sequential writer is stopped.");
        if (response.StatusCode != HttpStatusCode.OK || response.Headers.CacheControl?.NoStore != true)
            throw new InvalidDataException("The private V8 sequential capability response is invalid.");
        var capability = await ReadReceiverJsonAsync<V8PrivateSequentialCapability>(response, 4096, deadline.Token)
            .ConfigureAwait(false);
        if (capability.Protocol != V8SequentialReplacementHttp.NamedCapabilityVersion
            || capability.MaxPlainLength is <= 0 or > V8SequentialReplacementHttp.MaxSupportedPlainLength
            || capability.Target is not { ContentGeneration: >= 2, File: { } file }
            || file.DeploymentId != expected.DeploymentId || file.VolumeId != expected.VolumeId
            || file.KeyEpoch != expected.KeyEpoch || file.FileId == Guid.Empty
            || fileScope is not null && (file != fileScope || capability.Target.ContentGeneration != 2))
            throw new InvalidDataException("The private sequential hint does not match the selected verified owner volume.");
        return capability;
    }

    // Private owner-only adapter; the exact independently verified target is
    // still required. No public normal writer route or receiver access.
    internal async Task<V8PinnedReadScope> ReplacePrivateSequentialOwnerFileAsync(
        V8OwnerVolumesSession login, V8PinnedReadScope exactTarget, Guid operationId,
        long length, Stream plaintext, byte[] groupKey, ReadOnlyMemory<byte> communicationPassphrase,
        CancellationToken loginLifetime, CancellationToken ct = default, bool fileScoped = false)
    {
        RequireOwnerVolumesSession(login);
        if (!loginLifetime.CanBeCanceled || exactTarget?.File.DeploymentId != login.DeploymentId)
            throw new ArgumentException("The exact replacement must belong to this live owner login.", nameof(exactTarget));

        using var linked = CancellationTokenSource.CreateLinkedTokenSource(loginLifetime, ct);
        long maxLength = V8SequentialReplacementHttp.MaxPrivatePlainLength;
        if (fileScoped || length > maxLength)
        {
            var capability = await ReadPrivateNamedSequentialWriteCapabilityAsync(login, exactTarget.File.VolumeId, linked.Token, fileScoped ? exactTarget.File : null);
            if (capability?.Target != exactTarget || length > capability.MaxPlainLength)
                throw new InvalidDataException("The exact private sequential capability does not authorize this file length.");
            maxLength = capability.MaxPlainLength;
        }
        return await V8SequentialReplacementHttp.ReplaceAsync(exactTarget, operationId, length,
            plaintext, groupKey, login.Pin, communicationPassphrase, login.SigningSalt, login.SigningDerivationVersion,
            async (message, requestCt) =>
            {
                linked.Token.ThrowIfCancellationRequested();
                RequireOwnerVolumesSession(login);
                Uri uri = message.RequestUri ?? throw new InvalidDataException("Missing sequential endpoint.");
                if (uri.IsAbsoluteUri || !uri.OriginalString.StartsWith(V8SequentialReplacementHttp.Route + "/", StringComparison.Ordinal))
                    throw new InvalidDataException("The private sequential transport cannot leave its own API.");
                string path = fileScoped ? V8SequentialReplacementHttp.Route + V8PrivateDifferentialHttp.FilePath(exactTarget.File.FileId)
                    + uri.OriginalString[V8SequentialReplacementHttp.Route.Length..] : uri.OriginalString;
                using var authorized = CreateRequest(message.Method, path);
                message.RequestUri = authorized.RequestUri;
                message.Headers.Authorization = authorized.Headers.Authorization;
                message.Headers.CacheControl = authorized.Headers.CacheControl;
                foreach (var format in authorized.Headers.Accept) message.Headers.Accept.Add(format);
                return await _http.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, requestCt).ConfigureAwait(false);
            }, linked.Token, maxLength).ConfigureAwait(false);
    }
}
