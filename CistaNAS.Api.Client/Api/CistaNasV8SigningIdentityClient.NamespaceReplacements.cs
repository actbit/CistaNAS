using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Client.Api;

public sealed partial class CistaNasV8SigningIdentityClient
{
    internal async Task<bool> IsOwnerFileReplaceAvailableAsync(V8OwnerVolumesSession login, CancellationToken ct)
    {
        RequireOwnerVolumesSession(login);
        if (!IsNumericLoopbackSession && !IsVerifiedNormalWriterSession) return false;
        if (IsVerifiedNormalWriterSession)
            await ConfirmNormalResolvedWriterModeAsync(login, ct).ConfigureAwait(false);
        using var deadline = ReceiverDeadline(ct);
        using var request = CreateRequest(HttpMethod.Head, OwnerVolumesPath + "file-replace-capability");
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
        if (response.StatusCode == HttpStatusCode.NotFound || response.StatusCode == HttpStatusCode.MethodNotAllowed
            || response.StatusCode == HttpStatusCode.OK && response.Content.Headers.ContentType?.MediaType == "text/html") return false;
        if (response.StatusCode == HttpStatusCode.ServiceUnavailable)
            throw new InvalidOperationException("The V8 namespace writer is stopped.");
        if (response.StatusCode != HttpStatusCode.NoContent || response.Headers.CacheControl?.NoStore != true
            || !response.Headers.TryGetValues("X-CistaNAS-V8-Replace-Capability", out var capabilities)
            || !capabilities.SequenceEqual(new[] { "owner-file-replace-v1" }))
            throw new InvalidDataException("The V8 replace capability was not confirmed.");
        return true;
    }

    internal async Task<bool> ReplaceVerifiedOwnerFileNameAsync(V8OwnerVolumesSession login,
        V8FileReplaceProof supplied, V8ContactIdentityCard card, CancellationToken loginLifetime, CancellationToken ct = default)
    {
        RequireOwnerVolumesSession(login);
        if ((!IsNumericLoopbackSession && !IsVerifiedNormalWriterSession) || !loginLifetime.CanBeCanceled
            || V8NamespaceRecords.VerifyFileReplace(supplied, login.Pin, card) is not { } proof
            || proof.Source.Mutation is not { } m || m.DeploymentId != login.DeploymentId
            || proof.Source.OwnerId != login.OwnerId)
            throw new ArgumentException("An exact signed compound replacement and verified live owner writer session are required.");
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, loginLifetime);
        if (IsVerifiedNormalWriterSession)
            await ConfirmNormalResolvedWriterModeAsync(login, linked.Token).ConfigureAwait(false);
        byte[] frozen = JsonSerializer.SerializeToUtf8Bytes(proof, V8PinnedDescriptorJson);
        if (frozen.Length > 32768) throw new InvalidDataException("The V8 replacement request exceeds its wire bound.");
        using var deadline = ReceiverDeadline(linked.Token);
        for (int attempt = 0; ; attempt++)
        {
            deadline.Token.ThrowIfCancellationRequested();
            using var request = CreateRequest(HttpMethod.Post, FormattableString.Invariant(
                $"{OwnerVolumesPath}{m.VolumeId:D}/namespace/file-replacements?epoch={m.KeyEpoch}"));
            request.Content = new ByteArrayContent(frozen);
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            HttpResponseMessage response;
            try { response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token); }
            catch (HttpRequestException ex) when (attempt == 0 && ex.StatusCode is null && !deadline.IsCancellationRequested)
            { continue; } // Freeze the full compound proof; never replay one step independently.
            using (response)
            {
                deadline.Token.ThrowIfCancellationRequested();
                if (response.Headers.CacheControl?.NoStore != true)
                    throw new InvalidDataException("The V8 replacement response was not marked no-store.");
                if (response.StatusCode is HttpStatusCode.Created or HttpStatusCode.NoContent) return true;
                if (response.StatusCode == HttpStatusCode.Conflict) return false;
                throw UnexpectedStatus(response.StatusCode);
            }
        }
    }
}
