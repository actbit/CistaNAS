using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Client.Api;

public sealed partial class CistaNasV8SigningIdentityClient
{
    internal Task<bool> CreateVerifiedOwnerRootDirectoryAsync(V8OwnerVolumesSession login,
        V8AuthenticatedNamespaceRecord directory, CancellationToken loginLifetime, CancellationToken ct = default)
        => CreateVerifiedOwnerDirectoryAsync(login, directory, directChild: false, loginLifetime, ct);

    internal Task<bool> CreateVerifiedOwnerRootChildDirectoryAsync(V8OwnerVolumesSession login,
        V8AuthenticatedNamespaceRecord directory, CancellationToken loginLifetime, CancellationToken ct = default)
        => CreateVerifiedOwnerDirectoryAsync(login, directory, directChild: true, loginLifetime, ct);

    private async Task<bool> CreateVerifiedOwnerDirectoryAsync(V8OwnerVolumesSession login,
        V8AuthenticatedNamespaceRecord directory, bool directChild, CancellationToken loginLifetime, CancellationToken ct)
    {
        RequireOwnerVolumesSession(login);
        if (!loginLifetime.CanBeCanceled || directory?.Mutation is not { } m
            || m.DeploymentId != login.DeploymentId || m.VolumeId == Guid.Empty || m.KeyEpoch < 1
            || m.NodeId == Guid.Empty || m.NodeId != m.OperationId || m.NodeRevision != 1
            || m.ContentGeneration != 0 || (directChild ? m.ParentNodeId is null || m.ParentNodeId == Guid.Empty : m.ParentNodeId is not null)
            || m.FileId is not null
            || directory.OwnerId != login.OwnerId)
            throw new ArgumentException("An exact locally signed directory under an allowed parent and live login are required.");
        byte[] frozen = JsonSerializer.SerializeToUtf8Bytes(directory, V8PinnedDescriptorJson);
        if (frozen.Length > 8192) throw new InvalidDataException("The V8 directory record exceeds its wire bound.");
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, loginLifetime);
        using var deadline = ReceiverDeadline(linked.Token);
        for (int attempt = 0; ; attempt++)
        {
            deadline.Token.ThrowIfCancellationRequested();
            string family = directChild ? "root-child-directories" : "root-directories";
            using var request = CreateRequest(HttpMethod.Post, FormattableString.Invariant(
                $"{OwnerVolumesPath}{m.VolumeId:D}/namespace/{family}?epoch={m.KeyEpoch}"));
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
                    throw new InvalidDataException("The V8 directory response was not marked no-store.");
                if (response.StatusCode is HttpStatusCode.Created or HttpStatusCode.NoContent) return true;
                if (response.StatusCode == HttpStatusCode.Conflict) return false;
                throw UnexpectedStatus(response.StatusCode);
            }
        }
    }
}
