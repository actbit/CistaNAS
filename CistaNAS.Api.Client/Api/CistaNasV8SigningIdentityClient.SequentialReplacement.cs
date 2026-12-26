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
        V8OwnerVolumesSession login, Guid volumeId, CancellationToken ct = default, V8FileDekContext? fileScope = null, bool initialContinuation = false, bool resolvedScope = false)
    {
        RequireOwnerVolumesSession(login);
        var expected = GetExpectedOwnerScope(login, volumeId);
        if (!IsNumericLoopbackSession) return null;
        if (fileScope is not null && (fileScope.DeploymentId != expected.DeploymentId || fileScope.VolumeId != expected.VolumeId
            || fileScope.KeyEpoch != expected.KeyEpoch || fileScope.FileId == Guid.Empty))
            throw new ArgumentException("The scoped sequential bootstrap file is outside the selected owner volume.");
        if (resolvedScope && (!initialContinuation || fileScope is null))
            throw new ArgumentException("The resolved sequential continuation requires an exact file.");
        if (initialContinuation && fileScope is null)
            throw new ArgumentException("A streamed initial continuation requires an exact volume and file.");
        string prefix = resolvedScope ? V8SequentialReplacementHttp.ResolvedContinuationPath(fileScope!)
            : initialContinuation ? V8SequentialReplacementHttp.InitialContinuationPath(fileScope!)
            : V8SequentialReplacementHttp.Route + (fileScope is null ? "" : V8PrivateDifferentialHttp.FilePath(fileScope.FileId));
        using var deadline = ReceiverDeadline(ct);
        using var request = CreateRequest(HttpMethod.Get,
            prefix + $"/capability?volume={volumeId:D}");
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
        if (capability.Protocol != (resolvedScope ? V8SequentialReplacementHttp.ResolvedContinuationCapabilityVersion : initialContinuation ? V8SequentialReplacementHttp.InitialContinuationCapabilityVersion : V8SequentialReplacementHttp.NamedCapabilityVersion)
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
        CancellationToken loginLifetime, CancellationToken ct = default, bool fileScoped = false, bool initialContinuation = false, bool resolvedScope = false)
    {
        RequireOwnerVolumesSession(login);
        if (!loginLifetime.CanBeCanceled || exactTarget?.File.DeploymentId != login.DeploymentId)
            throw new ArgumentException("The exact replacement must belong to this live owner login.", nameof(exactTarget));

        if (resolvedScope && !initialContinuation) throw new ArgumentException("A resolved G2 continuation must be explicitly selected.");
        if (initialContinuation && (!fileScoped || exactTarget.ContentGeneration != 2 || !IsNumericLoopbackSession))
            throw new ArgumentException("The streamed initial continuation requires a scoped G2 private writer.");
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(loginLifetime, ct);
        long maxLength = V8SequentialReplacementHttp.MaxPrivatePlainLength;
        if (fileScoped || length > maxLength)
        {
            var capability = await ReadPrivateNamedSequentialWriteCapabilityAsync(login, exactTarget.File.VolumeId, linked.Token, fileScoped ? exactTarget.File : null, initialContinuation, resolvedScope);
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
                string path = resolvedScope ? V8SequentialReplacementHttp.ResolvedContinuationPath(exactTarget.File)
                    + uri.OriginalString[V8SequentialReplacementHttp.Route.Length..]
                    : initialContinuation ? V8SequentialReplacementHttp.InitialContinuationPath(exactTarget.File)
                    + uri.OriginalString[V8SequentialReplacementHttp.Route.Length..]
                    : fileScoped ? V8SequentialReplacementHttp.Route + V8PrivateDifferentialHttp.FilePath(exactTarget.File.FileId)
                    + uri.OriginalString[V8SequentialReplacementHttp.Route.Length..] : uri.OriginalString;
                using var authorized = CreateRequest(message.Method, path);
                message.RequestUri = authorized.RequestUri;
                message.Headers.Authorization = authorized.Headers.Authorization;
                message.Headers.CacheControl = authorized.Headers.CacheControl;
                foreach (var format in authorized.Headers.Accept) message.Headers.Accept.Add(format);
                return await _http.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, requestCt).ConfigureAwait(false);
            }, linked.Token, maxLength).ConfigureAwait(false);
    }
    // A separate opt-in known-length G1 creator, with an explicitly selected
    // volume, file identity, and independently pinned owner signed filename.
    internal async Task<V8PinnedReadScope> CreatePrivateNamedSequentialInitialAsync(V8OwnerVolumesSession login,
        V8OwnOwnerVolume volume, V8AuthenticatedNamespaceRecord name, V8ContactIdentityCard pinnedCard,
        long length, Stream plaintext, byte[] groupKey, ReadOnlyMemory<byte> communicationPassphrase,
        CancellationToken loginLifetime, CancellationToken ct = default, bool resolvedScope = false)
    {
        RequireOwnerVolumesSession(login);
        var expected = GetExpectedOwnerScope(login, volume.Scope.VolumeId);
        if (!IsNumericLoopbackSession || !loginLifetime.CanBeCanceled || volume.Scope != expected
            || name.Mutation is not { FileId: { } id, ContentGeneration: 1, NodeRevision: 1 } m
            || m.DeploymentId != expected.DeploymentId || m.VolumeId != expected.VolumeId || m.KeyEpoch != expected.KeyEpoch
            || !V8NamespaceRecords.Verify(m, login.Pin, pinnedCard, name))
            throw new ArgumentException("The named initial stream requires a private exact owner volume and signed filename.");
        var reservation = new V8SequentialReservation(new(new(m.DeploymentId, m.VolumeId, id, m.KeyEpoch), 1), m.OperationId,
            length, V8SequentialSavePreparation.PlainChunkLimit, name);
        if (!reservation.HasValidInitialNameShape) throw new ArgumentException("Invalid named initial stream coordinates.");
        string wirePrefix = V8SequentialReplacementHttp.InitialPath(reservation.Target.File);
        string prefix = resolvedScope ? V8SequentialReplacementHttp.ResolvedInitialPath(reservation.Target.File) : wirePrefix;
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, loginLifetime);
        using var deadline = ReceiverDeadline(linked.Token);
        using var probe = CreateRequest(HttpMethod.Get, prefix + $"/capability?volume={m.VolumeId:D}");
        using var response = await _http.SendAsync(probe, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
        if (response.StatusCode != HttpStatusCode.OK || response.Headers.CacheControl?.NoStore != true)
            throw new InvalidDataException("The exact named initial streaming capability is unavailable.");
        var capability = await ReadReceiverJsonAsync<V8PrivateSequentialCapability>(response, 4096, deadline.Token);
        if (capability.Protocol != (resolvedScope ? V8SequentialReplacementHttp.ResolvedInitialCapabilityVersion : V8SequentialReplacementHttp.InitialCapabilityVersion) || capability.Target != reservation.Target
            || capability.MaxPlainLength is <= 0 or > V8SequentialReplacementHttp.MaxSupportedPlainLength || length > capability.MaxPlainLength)
            throw new InvalidDataException("The initial streaming capability does not match the exact new file.");
        return await V8SequentialReplacementHttp.CreateNamedInitialAsync(reservation, plaintext, groupKey, login.Pin,
            communicationPassphrase, login.SigningSalt, login.SigningDerivationVersion,
            async (message, requestCt) =>
            {
                linked.Token.ThrowIfCancellationRequested();
                RequireOwnerVolumesSession(login);
                var uri = message.RequestUri ?? throw new InvalidDataException("Missing initial streaming endpoint.");
                if (uri.IsAbsoluteUri || !uri.OriginalString.StartsWith(wirePrefix + "/", StringComparison.Ordinal))
                    throw new InvalidDataException("The initial streaming transport cannot leave its exact API scope.");
                using var authorized = CreateRequest(message.Method, prefix + uri.OriginalString[wirePrefix.Length..]);
                message.RequestUri = authorized.RequestUri;
                message.Headers.Authorization = authorized.Headers.Authorization;
                message.Headers.CacheControl = authorized.Headers.CacheControl;
                foreach (var format in authorized.Headers.Accept) message.Headers.Accept.Add(format);
                return await _http.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, requestCt);
            }, linked.Token, capability.MaxPlainLength);
    }
}
