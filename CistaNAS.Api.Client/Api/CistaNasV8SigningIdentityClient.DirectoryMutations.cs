using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Client.Api;

public sealed partial class CistaNasV8SigningIdentityClient
{
    private sealed record DirectoryMoveRequest(V8AuthenticatedNamespaceRecord Previous, V8AuthenticatedNamespaceRecord Proposed);

    internal async Task<bool> IsOwnerDirectoryMutationAvailableAsync(V8OwnerVolumesSession login, CancellationToken ct)
    {
        RequireOwnerVolumesSession(login);
        using var deadline = ReceiverDeadline(ct);
        using var request = CreateRequest(HttpMethod.Head, OwnerVolumesPath + "directory-mutation-capability");
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
        if (response.StatusCode == HttpStatusCode.NotFound || response.StatusCode == HttpStatusCode.MethodNotAllowed
            || response.StatusCode == HttpStatusCode.OK && response.Content.Headers.ContentType?.MediaType == "text/html")
            return false;
        if (response.StatusCode == HttpStatusCode.ServiceUnavailable)
            throw new InvalidOperationException("The V8 directory writer is stopped.");
        if (response.StatusCode != HttpStatusCode.NoContent || response.Headers.CacheControl?.NoStore != true
            || !response.Headers.TryGetValues("X-CistaNAS-V8-Directory-Mutation-Capability", out var capabilities)
            || !capabilities.SequenceEqual(new[] { "owner-directory-mutation-v1" }))
            throw new InvalidDataException("The V8 directory mutation capability was not confirmed.");
        return true;
    }

    internal Task<bool> MoveVerifiedOwnerDirectoryAsync(V8OwnerVolumesSession login,
        V8AuthenticatedNamespaceRecord previous, V8AuthenticatedNamespaceRecord proposed,
        CancellationToken lifetime, CancellationToken ct = default)
    {
        if (previous.Mutation is not { FileId: null } before || proposed.Mutation is not { FileId: null } after
            || after.DeploymentId != before.DeploymentId || after.VolumeId != before.VolumeId || after.KeyEpoch != before.KeyEpoch
            || after.NodeId != before.NodeId || before.NodeRevision == long.MaxValue || after.NodeRevision != before.NodeRevision + 1
            || proposed.OwnerId != login.OwnerId || after.PreviousNameSha256 != V8NamespaceRecords.PreviousNameDigest(previous))
            throw new ArgumentException("An exact locally signed directory move is required.");
        return SendDirectoryMutationAsync(login, previous, "directory-moves", new DirectoryMoveRequest(previous, proposed), lifetime, ct);
    }

    internal Task<bool> UnlinkVerifiedOwnerDirectoryAsync(V8OwnerVolumesSession login,
        V8DirectoryUnlinkProof proof, CancellationToken lifetime, CancellationToken ct = default)
        => SendDirectoryMutationAsync(login, proof.PreviousName, "directory-unlinks", proof, lifetime, ct);

    private async Task<bool> SendDirectoryMutationAsync<T>(V8OwnerVolumesSession login, V8AuthenticatedNamespaceRecord previous,
        string route, T body, CancellationToken lifetime, CancellationToken ct)
    {
        RequireOwnerVolumesSession(login);
        if (!lifetime.CanBeCanceled || previous.Mutation is not { FileId: null, ContentGeneration: 0 } m
            || m.DeploymentId != login.DeploymentId || m.VolumeId == Guid.Empty || m.KeyEpoch < 1
            || previous.OwnerId != login.OwnerId || m.NodeId == Guid.Empty || m.NodeRevision < 1)
            throw new ArgumentException("An exact verified directory and live login are required.");
        byte[] frozen = JsonSerializer.SerializeToUtf8Bytes(body, V8PinnedDescriptorJson);
        if (frozen.Length > 16384) throw new InvalidDataException("The directory request exceeds its wire bound.");
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, lifetime);
        using var deadline = ReceiverDeadline(linked.Token);
        for (int attempt = 0; ; attempt++)
        {
            using var request = CreateRequest(HttpMethod.Post, FormattableString.Invariant(
                $"{OwnerVolumesPath}{m.VolumeId:D}/namespace/{route}?epoch={m.KeyEpoch}"));
            request.Content = new ByteArrayContent(frozen);
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            HttpResponseMessage response;
            try { response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token); }
            catch (HttpRequestException ex) when (attempt == 0 && ex.StatusCode is null && !deadline.IsCancellationRequested)
            { continue; }
            using (response)
            {
                deadline.Token.ThrowIfCancellationRequested();
                if (response.Headers.CacheControl?.NoStore != true) throw new InvalidDataException("The directory mutation response was not marked no-store.");
                if (response.StatusCode is HttpStatusCode.Created or HttpStatusCode.NoContent) return true;
                if (response.StatusCode == HttpStatusCode.Conflict) return false;
                throw UnexpectedStatus(response.StatusCode);
            }
        }
    }
}
