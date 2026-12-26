using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Client.Api;

public sealed partial class CistaNasV8SigningIdentityClient
{
    internal const long PrivateDifferentialMaxLength = V8DeltaSavePreparation.MaxLength;
    internal const int PrivateDifferentialMaxChangedChunks = 16;

    // A private file capability is only a hint. The mount must independently
    // verify the selected signed name and exact predecessor before accepting writes.
    internal async Task<V8PinnedReadScope?> ReadPrivateDifferentialCapabilityAsync(V8OwnerVolumesSession login,
        Guid volumeId, CancellationToken ct = default)
    {
        var expected = GetExpectedOwnerScope(login, volumeId);
        if (!IsNumericLoopbackSession) return null;
        using var deadline = ReceiverDeadline(ct);
        using var request = CreateRequest(HttpMethod.Get, V8PrivateDifferentialHttp.Route + $"/capability?volume={volumeId:D}");
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
        if (response.StatusCode == HttpStatusCode.NotFound
            || response.StatusCode == HttpStatusCode.OK && response.Content.Headers.ContentType?.MediaType == "text/html")
            return null;
        if (response.StatusCode == HttpStatusCode.ServiceUnavailable)
            throw new InvalidOperationException("The private V8 differential writer is stopped.");
        if (response.StatusCode != HttpStatusCode.OK || response.Headers.CacheControl?.NoStore != true)
            throw new InvalidDataException("The private V8 differential capability is invalid.");
        var target = await ReadReceiverJsonAsync<V8PinnedReadScope>(response, 4096, deadline.Token);
        if (target.ContentGeneration is < 3 or > V8DeltaSavePreparation.MaxGeneration
            || target.File is not { } file || file.DeploymentId != expected.DeploymentId || file.VolumeId != expected.VolumeId
            || file.KeyEpoch != expected.KeyEpoch || file.FileId == Guid.Empty)
            throw new InvalidDataException("The private differential hint does not match the selected owner volume.");
        return target;
    }

    internal async Task<V8PinnedReadScope> ReplacePrivateDifferentialOwnerFileAsync(V8OwnerVolumesSession login,
        V8VerifiedNamespaceEntry entry, V8PinnedReadScope target, Guid operation, long length,
        IReadOnlyCollection<int> changed, Func<int, int, CancellationToken, ValueTask<byte[]>> readChanged,
        byte[] groupKey, ReadOnlyMemory<byte> communication, CancellationToken loginLifetime, CancellationToken ct)
    {
        RequireOwnerVolumesSession(login);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(loginLifetime, ct);
        var (layout, save) = await ReadPrivateDifferentialBaselineAsync(login, entry, groupKey, loginLifetime, linked.Token);
        if (layout.Scope.File != target.File || layout.Scope.ContentGeneration != target.ContentGeneration - 1)
            throw new InvalidDataException("The verified differential predecessor changed.");
        using var draft = await V8DeltaSavePreparation.PrepareAsync(layout, save, operation, length, changed,
            readChanged, groupKey, login.Pin, communication, login.SigningSalt, login.SigningDerivationVersion, linked.Token);
        if (draft.Intent.Target != target) throw new InvalidDataException("Wrong prepared differential target.");
        return await PublishPrivateDifferentialOwnerFileAsync(login, draft, loginLifetime, linked.Token);
    }

    // Only the ordinary independently verified namespace entry is accepted
    // as authority for the encrypted layout. The private save-ID hint cannot
    // substitute for that metadata or the authenticated chunk commitment.
    internal async Task<(V8AuthenticatedFileReadDescriptor Layout, Guid SaveId)> ReadPrivateDifferentialBaselineAsync(
        V8OwnerVolumesSession login, V8VerifiedNamespaceEntry entry, byte[] groupKey,
        CancellationToken loginLifetime, CancellationToken ct = default)
    {
        RequireOwnerVolumesSession(login);
        ArgumentNullException.ThrowIfNull(entry);
        if (!IsNumericLoopbackSession || !loginLifetime.CanBeCanceled || groupKey is not { Length: 32 }
            || entry.FileScope is not { File: { } file } expected || entry.AuthenticatedName is null
            || entry.VerifiedMetadata is not { Length: > 0 and <= V8SignedMetadataLimit } metadata
            || expected.ContentGeneration is < 2 or >= V8DeltaSavePreparation.MaxGeneration
            || file.FileId == Guid.Empty || file.DeploymentId != login.DeploymentId || file.KeyEpoch != GetExpectedOwnerScope(login, file.VolumeId).KeyEpoch)
            throw new ArgumentException("A verified private owner namespace file is required.");
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(loginLifetime, ct);
        using var deadline = ReceiverDeadline(linked.Token);
        string path = $"{OwnerVolumesPath}{file.VolumeId:D}/files/{file.FileId:D}?epoch={file.KeyEpoch}&generation={expected.ContentGeneration}";
        using var descriptorRequest = CreateRequest(HttpMethod.Get, path);
        using var descriptorResponse = await _http.SendAsync(descriptorRequest, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
        if (descriptorResponse.StatusCode != HttpStatusCode.OK || descriptorResponse.Headers.CacheControl?.NoStore != true)
            throw new InvalidDataException("The current pinned owner descriptor is unavailable.");
        var wire = await ReadReceiverJsonAsync<V8PinnedDescriptorWire>(descriptorResponse, V8PinnedDescriptorLimit,
            deadline.Token, V8PinnedDescriptorJson);
        if (wire.Scope != expected || wire.EncryptedMetadata is not { } encrypted
            || !CryptographicOperations.FixedTimeEquals(encrypted, metadata)
            || wire.Chunks is not { Length: > 0 } chunks || chunks.Any(c => c is null || c.Revision < 0 || c.CiphertextLength < 1))
            throw new InvalidDataException("The differential predecessor does not match the verified owner metadata.");
        var layout = V8ReadManifestCommitment.OpenVerifiedLayout(expected, encrypted, wire.Dek, groupKey,
            chunks.Select(c => new V8PinnedChunkMetadata(c.Ordinal, c.Revision, c.CiphertextSha256)).ToArray());
        using var hintRequest = CreateRequest(HttpMethod.Get,
            V8PrivateDifferentialHttp.Route + $"/baseline/{expected.ContentGeneration}");
        using var hintResponse = await _http.SendAsync(hintRequest, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
        if (hintResponse.StatusCode != HttpStatusCode.OK || hintResponse.Headers.CacheControl?.NoStore != true)
            throw new InvalidDataException("The private differential predecessor hint is unavailable.");
        var hint = await ReadReceiverJsonAsync<V8PrivateDifferentialBaseline>(hintResponse, 4096, deadline.Token);
        if (hint.Scope != expected || hint.SaveId == Guid.Empty)
            throw new InvalidDataException("The predecessor operation hint does not match the verified scope.");
        return (layout, hint.SaveId);
    }

    // Private adapter: the caller is responsible for preparing the exact signed
    // draft from an independently pinned, authenticated previous layout. The
    // same draft/operation ID must survive a response loss; no new encryption
    // or operation ID is generated in a retry.
    internal async Task<V8PinnedReadScope> PublishPrivateDifferentialOwnerFileAsync(V8OwnerVolumesSession login,
        V8DeltaPreparedSave draft, CancellationToken loginLifetime, CancellationToken ct = default)
    {
        RequireOwnerVolumesSession(login);
        ArgumentNullException.ThrowIfNull(draft);
        var intent = draft.Intent;
        var expected = GetExpectedOwnerScope(login, intent.Target.File.VolumeId);
        if (!IsNumericLoopbackSession || !loginLifetime.CanBeCanceled
            || intent.Target.File.FileId == Guid.Empty || intent.Target.File.DeploymentId != expected.DeploymentId
            || intent.Target.File.KeyEpoch != expected.KeyEpoch
            || intent.OwnerProof.OwnerId != login.OwnerId
            || intent.Target.ContentGeneration is < 3 or > V8DeltaSavePreparation.MaxGeneration)
            throw new ArgumentException("The differential save requires an exact live private owner session.");
        var changed = intent.Chunks.Where(c => c.Changed).ToArray();
        if (draft.ChangedCiphertext.Count != changed.Length
            || changed.Any(c => !draft.ChangedCiphertext.TryGetValue(c.Ordinal, out var body)
                || body.Length != c.CiphertextLength
                || !string.Equals(Convert.ToHexString(SHA256.HashData(body)), c.CiphertextSha256, StringComparison.Ordinal)))
            throw new InvalidDataException("The prepared exact changed ciphertext set is required.");
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(loginLifetime, ct);
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(intent, new JsonSerializerOptions(JsonSerializerDefaults.Web));
        if (json.Length > V8PrivateDifferentialHttp.MaxIntentBytes)
            throw new InvalidDataException("The private differential intent exceeds its wire bound.");
        try
        {
            using (var begin = await SendExactAsync("/begin", json, "application/json", linked.Token))
                if (begin.StatusCode != HttpStatusCode.NoContent) throw new InvalidDataException("Unexpected differential admission response.");
            foreach (var chunk in changed)
            {
                using var stage = await SendExactAsync($"/stage/{intent.Target.ContentGeneration}/{intent.SaveId:N}/{chunk.Ordinal}",
                    draft.ChangedCiphertext[chunk.Ordinal], "application/octet-stream", linked.Token);
                if (stage.StatusCode != HttpStatusCode.NoContent) throw new InvalidDataException("Unexpected differential stage response.");
            }
            // A response can also be interrupted after its headers; repeat
            // only the identical final request, and never on a protocol mismatch.
            for (int attempt = 0; ; attempt++)
            {
                using var deadline = ReceiverDeadline(linked.Token);
                using var final = await SendExactAsync("/final", json, "application/json", deadline.Token);
                if (final.StatusCode != HttpStatusCode.OK)
                    throw new InvalidDataException("Unexpected differential completion response.");
                V8PinnedReadScope completed;
                try { completed = await ReadReceiverJsonAsync<V8PinnedReadScope>(final, 4096, deadline.Token).ConfigureAwait(false); }
                catch (IOException) when (attempt == 0 && !linked.IsCancellationRequested) { continue; }
                catch (HttpRequestException ex) when (attempt == 0 && !linked.IsCancellationRequested
                    && ex.HttpRequestError == HttpRequestError.ResponseEnded) { continue; }
                if (completed != intent.Target) throw new InvalidDataException("The differential completion does not match the requested generation.");
                return completed;
            }
        }
        finally { CryptographicOperations.ZeroMemory(json); }

        async Task<HttpResponseMessage> SendExactAsync(string path, byte[] payload, string contentType, CancellationToken token)
        {
            for (int attempt = 0; ; attempt++)
            {
                token.ThrowIfCancellationRequested();
                RequireOwnerVolumesSession(login);
                using var request = CreateRequest(HttpMethod.Post, V8PrivateDifferentialHttp.Route + path);
                request.Content = new ByteArrayContent(payload);
                request.Content.Headers.ContentType = new(contentType);
                HttpResponseMessage response;
                try { response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false); }
                catch (HttpRequestException ex) when (attempt == 0 && !token.IsCancellationRequested
                    && ex.HttpRequestError is HttpRequestError.ResponseEnded or HttpRequestError.ConnectionError)
                { continue; }
                catch (OperationCanceledException) when (attempt == 0 && !token.IsCancellationRequested)
                { continue; }
                // Retry only an uncertain transient response, never conflict,
                // authentication failure, redirect, or the stopped-writer policy.
                if (response.StatusCode is HttpStatusCode.BadGateway or HttpStatusCode.GatewayTimeout && attempt == 0)
                {
                    response.Dispose();
                    continue;
                }
                if (response.Headers.CacheControl?.NoStore != true)
                {
                    response.Dispose();
                    throw new InvalidDataException("The private differential response is not explicitly non-cacheable.");
                }
                if (!response.IsSuccessStatusCode)
                {
                    var status = response.StatusCode;
                    response.Dispose();
                    throw new HttpRequestException("The private differential request was rejected.", null, status);
                }
                return response;
            }
        }
    }
}
