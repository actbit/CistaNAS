using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Client.Api;

public sealed partial class CistaNasV8SigningIdentityClient
{
    internal Task<bool> UnlinkVerifiedOwnerRootFileAsync(V8OwnerVolumesSession login,
        V8RootFileUnlinkProof proof, CancellationToken loginLifetime, CancellationToken ct = default)
        => UnlinkVerifiedOwnerFileCoreAsync(login, proof, loginLifetime, general: false, ct);

    internal Task<bool> UnlinkVerifiedOwnerFileAsync(V8OwnerVolumesSession login,
        V8RootFileUnlinkProof proof, CancellationToken loginLifetime, CancellationToken ct = default)
        => UnlinkVerifiedOwnerFileCoreAsync(login, proof, loginLifetime, general: true, ct);

    internal async Task<bool> IsOwnerFileUnlinkAvailableAsync(V8OwnerVolumesSession login, CancellationToken ct)
    {
        RequireOwnerVolumesSession(login);
        using var deadline = ReceiverDeadline(ct);
        using var request = CreateRequest(HttpMethod.Head, OwnerVolumesPath + "file-unlink-capability");
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
        if (response.StatusCode == HttpStatusCode.NotFound || response.StatusCode == HttpStatusCode.MethodNotAllowed
            || response.StatusCode == HttpStatusCode.OK && response.Content.Headers.ContentType?.MediaType == "text/html")
            return false;
        if (response.StatusCode == HttpStatusCode.ServiceUnavailable)
            throw new InvalidOperationException("The V8 unlink writer is stopped.");
        if (response.StatusCode != HttpStatusCode.NoContent || response.Headers.CacheControl?.NoStore != true
            || !response.Headers.TryGetValues("X-CistaNAS-V8-Unlink-Capability", out var capabilities)
            || !capabilities.SequenceEqual(new[] { "owner-file-unlink-v2" }))
            throw new InvalidDataException("The V8 unlink capability was not confirmed.");
        return true;
    }

    private async Task<bool> UnlinkVerifiedOwnerFileCoreAsync(V8OwnerVolumesSession login,
        V8RootFileUnlinkProof proof, CancellationToken loginLifetime, bool general, CancellationToken ct)
    {
        RequireOwnerVolumesSession(login);
        if (!loginLifetime.CanBeCanceled
            || proof is not { PreviousName: { Mutation: { } m } previous }
            || !general && (m.ParentNodeId is not null || m.NodeRevision is not (1 or 2))
            || general && m.NodeRevision < 1
            || m.DeploymentId != login.DeploymentId || m.VolumeId == Guid.Empty || m.KeyEpoch < 1 || m.FileId is null
            || proof.ReplacementMoveOperationId is not null || proof.OperationId == Guid.Empty || proof.ObservedContentGeneration < m.ContentGeneration || previous.OwnerId != login.OwnerId)
            throw new ArgumentException("An exact locally signed root unlink and live login are required.");
        byte[] frozen = JsonSerializer.SerializeToUtf8Bytes(proof, V8PinnedDescriptorJson);
        if (frozen.Length > 16384) throw new InvalidDataException("The V8 unlink request exceeds its wire bound.");
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, loginLifetime);
        using var deadline = ReceiverDeadline(linked.Token);
        for (int attempt = 0; ; attempt++)
        {
            deadline.Token.ThrowIfCancellationRequested();
            using var request = CreateRequest(HttpMethod.Post, FormattableString.Invariant(
                $"{OwnerVolumesPath}{m.VolumeId:D}/namespace/{(general ? "file-unlinks" : "root-unlinks")}?epoch={m.KeyEpoch}"));
            request.Content = new ByteArrayContent(frozen);
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            HttpResponseMessage response;
            try { response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token); }
            catch (HttpRequestException ex) when (attempt == 0 && ex.StatusCode is null && !deadline.IsCancellationRequested)
            { continue; } // Retry exactly these bytes after an ambiguous transport result.
            using (response)
            {
                deadline.Token.ThrowIfCancellationRequested();
                if (response.Headers.CacheControl?.NoStore != true)
                    throw new InvalidDataException("The V8 unlink response was not marked no-store.");
                if (response.StatusCode is HttpStatusCode.Created or HttpStatusCode.NoContent) return true;
                if (response.StatusCode == HttpStatusCode.Conflict) return false;
                throw UnexpectedStatus(response.StatusCode);
            }
        }
    }
}
