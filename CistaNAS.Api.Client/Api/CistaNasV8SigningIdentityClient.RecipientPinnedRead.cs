using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Client.Api;

public sealed partial class CistaNasV8SigningIdentityClient
{
    private const int V8PinnedDescriptorLimit = 128 * 1024;
    private const int V8SignedMetadataLimit = 4096;
    private static readonly JsonSerializerOptions V8PinnedDescriptorJson = new(JsonSerializerDefaults.Web)
    {
        MaxDepth = 12,
        PropertyNameCaseInsensitive = false,
        NumberHandling = JsonNumberHandling.Strict,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        AllowDuplicateProperties = false,
    };

    /// <summary>Known-file, full-replacement adapter for the bounded V8 HTTPS read path.
    /// The caller must independently pin current scope and verify the authority's signed
    /// encrypted metadata before calling. These values cannot be sourced from the same
    /// descriptor response. The login lifetime must cover all reads.</summary>
    internal Task<V8PinnedFileReader> OpenRecipientPinnedFileAsync(V8ReceiverSlotsSession login,
        V8ReceivedKey received, V8PinnedReadScope expected, ReadOnlyMemory<byte> verifiedEncryptedMetadata,
        ReadOnlySpan<byte> slotPassphrase, CancellationToken loginLifetime, CancellationToken ct = default)
    {
        RequireReceiverScope(login);
        ArgumentNullException.ThrowIfNull(received);
        if (!loginLifetime.CanBeCanceled || verifiedEncryptedMetadata.Length is < 1 or > V8SignedMetadataLimit
            || expected?.File is not { } file || file.FileId == Guid.Empty || expected.ContentGeneration < 1
            || !ReferenceEquals(received.Login, login) || file.DeploymentId != login.DeploymentId
            || file.VolumeId != received.VolumeId || file.KeyEpoch != received.KeyEpoch)
            throw new ArgumentException("A verified V8 file, matching recipient attachment and live login are required.");

        ct.ThrowIfCancellationRequested();
        loginLifetime.ThrowIfCancellationRequested();
        byte[] metadata = verifiedEncryptedMetadata.ToArray();
        byte[] key = OpenReceivedKey(login, received, slotPassphrase);
        return OpenAsync(login, received.Expected.SlotId, expected, metadata, key, loginLifetime, ct);
    }

    private async Task<V8PinnedFileReader> OpenAsync(V8ReceiverSlotsSession login, Guid slotId,
        V8PinnedReadScope expected, byte[] metadata, byte[] groupKey, CancellationToken loginLifetime,
        CancellationToken ct)
    {
        try
        {
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, loginLifetime);
            using var deadline = ReceiverDeadline(linked.Token);
            var file = expected.File;
            string path = $"{ReceiverSlotsPath}/{slotId:D}/volumes/{file.VolumeId:D}/files/{file.FileId:D}";
            string query = FormattableString.Invariant($"?epoch={file.KeyEpoch}&generation={expected.ContentGeneration}");
            using var request = CreateRequest(HttpMethod.Get, path + query);
            using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead,
                deadline.Token).ConfigureAwait(false);
            if (response.StatusCode != HttpStatusCode.OK) throw UnexpectedStatus(response.StatusCode);
            if (response.Headers.CacheControl?.NoStore != true)
                throw new InvalidDataException("The V8 descriptor response was not marked no-store.");
            var wire = await ReadReceiverJsonAsync<V8PinnedDescriptorWire>(response, V8PinnedDescriptorLimit,
                deadline.Token, V8PinnedDescriptorJson).ConfigureAwait(false);
            if (wire.Scope != expected || wire.EncryptedMetadata is not { } encrypted
                || !CryptographicOperations.FixedTimeEquals(encrypted, metadata)
                || wire.Chunks is not { Length: > 0 } chunks
                || chunks.Any(c => c is null || c.CiphertextLength < 1))
                throw new InvalidDataException("The V8 descriptor does not match verified metadata.");
            // The current bounded full-save wire does not carry a revision; it supports revision zero only.
            // Non-zero revisions require authenticated revision metadata in a different wire version.
            var descriptor = V8ReadManifestCommitment.OpenVerifiedLayout(expected, encrypted, wire.Dek, groupKey,
                chunks.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
            deadline.Token.ThrowIfCancellationRequested();
            return V8PinnedFileReader.Open(expected, descriptor, groupKey, FetchAsync, loginLifetime);

            async ValueTask<V8PinnedChunkReceipt> FetchAsync(V8PinnedChunkRequest selection, Memory<byte> body,
                CancellationToken stop)
            {
                RequireReceiverScope(login);
                if (selection.Scope != expected || selection.Revision != 0
                    || selection.Ordinal < 0 || selection.Ordinal >= chunks.Length
                    || body.Length != selection.BodyLength || chunks[selection.Ordinal].CiphertextLength != body.Length)
                    throw new InvalidDataException("The V8 chunk request does not match the descriptor.");
                string ordinal = selection.Ordinal.ToString(CultureInfo.InvariantCulture);
                string generation = expected.ContentGeneration.ToString(CultureInfo.InvariantCulture);
                using var chunkDeadline = ReceiverDeadline(stop);
                using var chunkRequest = CreateRequest(HttpMethod.Get, path + "/chunks/" + ordinal + query);
                chunkRequest.Headers.Accept.Clear();
                chunkRequest.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/octet-stream"));
                using var reply = await _http.SendAsync(chunkRequest, HttpCompletionOption.ResponseHeadersRead,
                    chunkDeadline.Token).ConfigureAwait(false);
                if (reply.StatusCode != HttpStatusCode.OK) throw UnexpectedStatus(reply.StatusCode);
                if (reply.Headers.CacheControl?.NoStore != true
                    || reply.Content.Headers.ContentLength != body.Length
                    || !string.Equals(reply.Content.Headers.ContentType?.MediaType, "application/octet-stream",
                        StringComparison.OrdinalIgnoreCase)
                    || !HasSingleHeader(reply, "X-Cista-V8-Generation", generation)
                    || !HasSingleHeader(reply, "X-Cista-V8-Ordinal", ordinal))
                    throw new InvalidDataException("The V8 chunk response has incorrect scope or length.");
                await using var stream = await reply.Content.ReadAsStreamAsync(chunkDeadline.Token).ConfigureAwait(false);
                await stream.ReadExactlyAsync(body, chunkDeadline.Token).ConfigureAwait(false);
                if (await stream.ReadAsync(new byte[1], chunkDeadline.Token).ConfigureAwait(false) != 0)
                    throw new InvalidDataException("The V8 chunk exceeds its declared length.");
                chunkDeadline.Token.ThrowIfCancellationRequested();
                return new(selection, body.Length);
            }
        }
        finally { CryptographicOperations.ZeroMemory(groupKey); }
    }

    private static bool HasSingleHeader(HttpResponseMessage response, string header, string expected)
        => response.Headers.TryGetValues(header, out var values) && values.SequenceEqual([expected], StringComparer.Ordinal);

    private sealed record V8PinnedDescriptorWire(V8PinnedReadScope Scope, byte[] EncryptedMetadata,
        V8FileDekRecord Dek, V8PinnedChunkWire[] Chunks);
    private sealed record V8PinnedChunkWire(int Ordinal, int CiphertextLength, string CiphertextSha256);
}
