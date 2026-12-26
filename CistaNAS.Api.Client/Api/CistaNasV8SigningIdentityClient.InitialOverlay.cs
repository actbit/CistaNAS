using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Client.Api;

public sealed partial class CistaNasV8SigningIdentityClient
{
    internal async Task<V8InitialOverlaySession> OpenPrivateInitialOverlaySessionAsync(V8OwnerVolumesSession login,
        V8OwnOwnerVolume volume, V8AuthenticatedNamespaceRecord name, V8ContactIdentityCard pinnedCard,
        CancellationToken loginLifetime, CancellationToken ct = default, bool resolvedScope = false)
    {
        RequireOwnerVolumesSession(login);
        var scope = GetExpectedOwnerScope(login, volume.Scope.VolumeId);
        if (!IsNumericLoopbackSession || !loginLifetime.CanBeCanceled || scope != volume.Scope
            || name.Mutation is not { FileId: { } fileId, ContentGeneration: 1, NodeRevision: 1 } m
            || m.DeploymentId != scope.DeploymentId || m.VolumeId != scope.VolumeId || m.KeyEpoch != scope.KeyEpoch
            || !V8NamespaceRecords.Verify(m, login.Pin, pinnedCard, name))
            throw new InvalidDataException("An explicit private owner volume and signed initial name are required.");
        var target = new V8PinnedReadScope(new(m.DeploymentId, m.VolumeId, fileId, m.KeyEpoch), 1);
        string prefix = resolvedScope ? V8SequentialReplacementHttp.ResolvedInitialPath(target.File) : V8SequentialReplacementHttp.InitialPath(target.File);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(loginLifetime, ct);
        using var deadline = ReceiverDeadline(linked.Token);
        using var probe = CreateRequest(HttpMethod.Get, prefix + "/overlay-capability");
        using var response = await _http.SendAsync(probe, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
        if (response.StatusCode != HttpStatusCode.OK || response.Headers.CacheControl?.NoStore != true)
            throw new InvalidDataException("The exact initial overlay capability is not available.");
        var capability = await ReadReceiverJsonAsync<V8PrivateInitialOverlayCapability>(response, 4096, deadline.Token);
        if (capability.Protocol != (resolvedScope ? V8SequentialReplacementHttp.ResolvedInitialOverlayCapabilityVersion : V8InitialOverlayHttp.CapabilityVersion) || capability.Target != target
            || capability.MaxPlainLength is <= 0 or > V8SequentialSavePreparation.MaxSupportedPlainLength
            || capability.MaxCandidates is < 1 or > V8InitialOverlayPage.MaxRetainedCandidates)
            throw new InvalidDataException("The negotiated initial overlay bounds differ from its exact scope.");
        var reservation = new V8InitialOverlayReservation(target, Guid.NewGuid(), m.OperationId, capability.MaxPlainLength, name);
        byte[] begin = JsonSerializer.SerializeToUtf8Bytes(reservation, new JsonSerializerOptions(JsonSerializerDefaults.Web));
        await SendInitialOverlayMutationRetryAsync(login, HttpMethod.Post, prefix + "/overlay-begin", begin,
            "application/json", null, linked.Token);
        return new(reservation,
            async (declaration, body, token) =>
            {
                using var stop = CancellationTokenSource.CreateLinkedTokenSource(loginLifetime, token);
                await SendInitialOverlayMutationAsync(login, HttpMethod.Put,
                    prefix + V8InitialOverlayHttp.CandidatePath(declaration.Coordinate),
                    body, "application/octet-stream", declaration.CiphertextSha256, stop.Token);
            },
            async (declaration, token) =>
            {
                using var stop = CancellationTokenSource.CreateLinkedTokenSource(loginLifetime, token);
                using var readDeadline = ReceiverDeadline(stop.Token);
                RequireOwnerVolumesSession(login);
                using var request = CreateRequest(HttpMethod.Get, prefix + V8InitialOverlayHttp.CandidatePath(declaration.Coordinate));
                request.Headers.Add(V8InitialOverlayHttp.HashHeader, declaration.CiphertextSha256);
                using var reply = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, readDeadline.Token);
                if (reply.StatusCode != HttpStatusCode.OK || reply.Headers.CacheControl?.NoStore != true
                    || reply.Content.Headers.ContentType?.MediaType != "application/octet-stream"
                    || reply.Content.Headers.ContentLength != V8InitialOverlayPage.CiphertextBytes)
                    throw new InvalidDataException("The exact initial candidate is unavailable.");
                byte[] payload = new byte[V8InitialOverlayPage.CiphertextBytes], extra = new byte[1];
                try
                {
                    await using var source = await reply.Content.ReadAsStreamAsync(readDeadline.Token);
                    await source.ReadExactlyAsync(payload.AsMemory(), readDeadline.Token);
                    if (await source.ReadAsync(extra.AsMemory(), readDeadline.Token) != 0)
                        throw new InvalidDataException("The initial candidate exceeded its exact body length.");
                    return payload;
                }
                catch { CryptographicOperations.ZeroMemory(payload); throw; }
                finally { CryptographicOperations.ZeroMemory(extra); }
            }, resolvedScope: resolvedScope);
    }

    internal async Task<V8PinnedReadScope> PublishPrivateInitialOverlayAsync(V8OwnerVolumesSession login,
        V8OwnOwnerVolume volume, V8InitialOverlaySession overlay, V8ContactIdentityCard pinnedCard,
        long length, Stream plaintext, byte[] groupKey, ReadOnlyMemory<byte> communicationPassphrase,
        CancellationToken loginLifetime, CancellationToken ct = default)
    {
        RequireOwnerVolumesSession(login);
        var reservation = overlay.Reservation;
        var exact = reservation.Freeze(length);
        var expected = GetExpectedOwnerScope(login, volume.Scope.VolumeId);
        if (!IsNumericLoopbackSession || volume.Scope != expected || !loginLifetime.CanBeCanceled
            || exact.Target.File.DeploymentId != expected.DeploymentId || exact.Target.File.VolumeId != expected.VolumeId
            || exact.Target.File.KeyEpoch != expected.KeyEpoch
            || !V8NamespaceRecords.Verify(reservation.InitialName.Mutation, login.Pin, pinnedCard, reservation.InitialName))
            throw new InvalidDataException("The exact initial overlay volume or signed name differs.");
        string prefix = overlay.ResolvedScope ? V8SequentialReplacementHttp.ResolvedInitialPath(exact.Target.File) : V8SequentialReplacementHttp.InitialPath(exact.Target.File);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(loginLifetime, ct);
        await SendInitialOverlayMutationRetryAsync(login, HttpMethod.Post,
            prefix + V8InitialOverlayHttp.DraftPath(reservation) + $"/freeze?length={length}", ReadOnlyMemory<byte>.Empty,
            "application/octet-stream", null, linked.Token);
        return await CreatePrivateNamedSequentialInitialAsync(login, volume, reservation.InitialName, pinnedCard,
            length, plaintext, groupKey, communicationPassphrase, loginLifetime, ct, resolvedScope: overlay.ResolvedScope);
    }

    private async Task SendInitialOverlayMutationRetryAsync(V8OwnerVolumesSession login, HttpMethod method,
        string relative, ReadOnlyMemory<byte> body, string mime, string? hash, CancellationToken token)
    {
        try { await SendInitialOverlayMutationAsync(login, method, relative, body, mime, hash, token); }
        catch (V8SequentialUnknownResultException) when (!token.IsCancellationRequested)
        { await SendInitialOverlayMutationAsync(login, method, relative, body, mime, hash, token); }
    }

    private async Task SendInitialOverlayMutationAsync(V8OwnerVolumesSession login, HttpMethod method,
        string relative, ReadOnlyMemory<byte> body, string mime, string? hash, CancellationToken token)
    {
        RequireOwnerVolumesSession(login);
        using var deadline = ReceiverDeadline(token);
        using var request = CreateRequest(method, relative);
        if (!body.IsEmpty)
        {
            request.Content = new ReadOnlyMemoryContent(body);
            request.Content.Headers.ContentType = new MediaTypeHeaderValue(mime);
        }
        if (hash is not null) request.Headers.Add(V8InitialOverlayHttp.HashHeader, hash);
        try
        {
            using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            if (response.StatusCode != HttpStatusCode.NoContent || response.Headers.CacheControl?.NoStore != true)
                throw new InvalidDataException("The exact initial draft mutation was denied.");
        }
        catch (HttpRequestException) when (!token.IsCancellationRequested) { throw new V8SequentialUnknownResultException(); }
        catch (OperationCanceledException) when (!token.IsCancellationRequested && deadline.IsCancellationRequested)
        { throw new V8SequentialUnknownResultException(); }
    }
}
