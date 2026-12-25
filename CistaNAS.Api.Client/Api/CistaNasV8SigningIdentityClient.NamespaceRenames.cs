using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Client.Api;

public sealed partial class CistaNasV8SigningIdentityClient
{
    private sealed record RenameRequest(V8AuthenticatedNamespaceRecord Previous, V8AuthenticatedNamespaceRecord Proposed);

    internal async Task<bool> RenameFirstVerifiedOwnerRootFileAsync(V8OwnerVolumesSession login,
        V8AuthenticatedNamespaceRecord previous, V8AuthenticatedNamespaceRecord proposed, CancellationToken loginLifetime, CancellationToken ct = default)
    {
        RequireOwnerVolumesSession(login);
        if (!loginLifetime.CanBeCanceled || previous?.Mutation is not { } before || proposed?.Mutation is not { } m
            || m.DeploymentId != login.DeploymentId || m.VolumeId == Guid.Empty || m.KeyEpoch < 1
            || before.DeploymentId != m.DeploymentId || before.VolumeId != m.VolumeId || before.KeyEpoch != m.KeyEpoch
            || m.NodeId == Guid.Empty || before.NodeId != m.NodeId || m.OperationId == Guid.Empty
            || m.NodeRevision != 2 || before.NodeRevision != 1 || m.ContentGeneration < 1
            || m.ParentNodeId is not null || before.ParentNodeId is not null
            || m.FileId is null || before.FileId != m.FileId || previous.OwnerId != login.OwnerId
            || proposed.OwnerId != login.OwnerId)
            throw new ArgumentException("An exact locally signed first root rename and live login are required.");
        byte[] frozen = JsonSerializer.SerializeToUtf8Bytes(new RenameRequest(previous, proposed), V8PinnedDescriptorJson);
        if (frozen.Length > 16384) throw new InvalidDataException("The V8 rename request exceeds its wire bound.");
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, loginLifetime);
        using var deadline = ReceiverDeadline(linked.Token);
        for (int attempt = 0; ; attempt++)
        {
            deadline.Token.ThrowIfCancellationRequested();
            using var request = CreateRequest(HttpMethod.Post, FormattableString.Invariant(
                $"{OwnerVolumesPath}{m.VolumeId:D}/namespace/root-renames?epoch={m.KeyEpoch}"));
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
                    throw new InvalidDataException("The V8 rename response was not marked no-store.");
                if (response.StatusCode is HttpStatusCode.Created or HttpStatusCode.NoContent) return true;
                if (response.StatusCode == HttpStatusCode.Conflict) return false;
                throw UnexpectedStatus(response.StatusCode);
            }
        }
    }
}
