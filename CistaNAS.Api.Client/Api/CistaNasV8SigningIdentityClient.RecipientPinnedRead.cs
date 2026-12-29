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

    private const int V8ReceivedFileHintMaxOffset = 65_536;

    /// <summary>Coordinates from an untrusted discovery page. Selecting one does not
    /// satisfy the independently verified scope and signed metadata required to open it.</summary>
    internal sealed record V8ReceivedFileHint(Guid FileId, long ContentGeneration);
    internal sealed record V8ReceivedFileHintPage(V8ReceivedFileHint[] Items, int? NextOffset);

    internal async Task<V8ReceivedFileHintPage?> ListReceivedFileHintsAsync(V8ReceiverSlotsSession login,
        V8ReceivedKey received, CancellationToken loginLifetime, int offset = 0, int limit = 32,
        CancellationToken ct = default)
    {
        RequireReceiverScope(login);
        ArgumentNullException.ThrowIfNull(received);
        if (!ReferenceEquals(received.Login, login) || !loginLifetime.CanBeCanceled)
            throw new ArgumentException("A verified attachment and its active receiver login are required.");
        if (offset is < 0 or > V8ReceivedFileHintMaxOffset)
            throw new ArgumentOutOfRangeException(nameof(offset));
        if (limit is < 1 or > 64) throw new ArgumentOutOfRangeException(nameof(limit));
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, loginLifetime);
        linked.Token.ThrowIfCancellationRequested();
        using var deadline = ReceiverDeadline(linked.Token);
        var scope = received.Expected;
        var path = FormattableString.Invariant(
            $"{ReceiverSlotsPath}/{scope.SlotId:D}/volumes/{scope.VolumeId:D}/files?epoch={scope.KeyEpoch}&offset={offset}&limit={limit}");
        using var request = CreateRequest(HttpMethod.Get, path);
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead,
            deadline.Token).ConfigureAwait(false);
        deadline.Token.ThrowIfCancellationRequested();
        if (ReceiverUnavailable(response)) return null;
        if (response.StatusCode != HttpStatusCode.OK) throw UnexpectedReceiverStatus(response.StatusCode);
        if (response.Headers.CacheControl?.NoStore != true)
            throw new InvalidDataException("The V8 file discovery response was not marked no-store.");
        var page = await ReadReceiverJsonAsync<V8ReceivedFileHintPage>(response, 8 * 1024,
            deadline.Token, V8PinnedDescriptorJson).ConfigureAwait(false);
        if (page.Items is null || page.Items.Length > limit
            || page.Items.Any(hint => hint is null || hint.FileId == Guid.Empty || hint.ContentGeneration < 1)
            || page.Items.Select(hint => hint.FileId).Distinct().Count() != page.Items.Length
            || (page.NextOffset is int next
                && (next != offset + limit || next > V8ReceivedFileHintMaxOffset || page.Items.Length != limit)))
            throw new InvalidDataException("Invalid V8 received-file discovery response.");
        deadline.Token.ThrowIfCancellationRequested();
        return page;
    }

    /// <summary>Shared recipient opening from an independently supplied owner proof and expected
    /// file generation. A hint cannot supply trusted coordinates, and this method does not decide freshness.</summary>
    internal Task<V8PinnedFileReader> OpenOwnerSignedRecipientFileAsync(V8ReceiverSlotsSession login,
        V8ReceivedKey received, V8ReceivedFileHint selected, V8PinnedReadScope independentlyVerifiedScope,
        V8ConferredFileProof proof, ReadOnlyMemory<byte> candidateEncryptedMetadata, ReadOnlySpan<byte> slotPassphrase,
        CancellationToken loginLifetime, CancellationToken ct = default, bool allowAuthenticatedRamCache = false)
    {
        RequireReceiverScope(login);
        ArgumentNullException.ThrowIfNull(received);
        ArgumentNullException.ThrowIfNull(selected);
        if (!ReferenceEquals(received.Login, login) || independentlyVerifiedScope?.File is not { } file
            || file.DeploymentId != login.DeploymentId || file.VolumeId != received.VolumeId
            || file.KeyEpoch != received.KeyEpoch || file.FileId != selected.FileId
            || independentlyVerifiedScope.ContentGeneration != selected.ContentGeneration)
            throw new ArgumentException("The owner proof does not match this recipient slot and selected generation.");
        ct.ThrowIfCancellationRequested();
        loginLifetime.ThrowIfCancellationRequested();
        // ReadReceivedKeyAsync already checked this public key against the independent owner pin
        // and authorized recipient policy. Never use one supplied by the candidate proof.
        var owner = V8ContactIdentity.CreateCard(login.DeploymentId, received.Expected.OwnerId, received.OwnerSigningKey);
        byte[] verified = V8ConferredFileVerification.VerifyMetadata(independentlyVerifiedScope,
            new(owner.UserId, owner.Fingerprint), owner, proof, candidateEncryptedMetadata.Span)
            ?? throw new InvalidDataException("The V8 file proof or encrypted metadata did not authenticate.");
        return OpenSelectedRecipientFileAsync(login, received, selected, independentlyVerifiedScope,
            verified, slotPassphrase, loginLifetime, ct, allowAuthenticatedRamCache);
    }

    private sealed record OwnerProofDelivery(V8ConferredFileProof Proof, byte[] EncryptedMetadata);

    /// <summary>Retrieve an owner-signed statement via the authorizing recipient route;
    /// the response is not itself a trust source. Verify it under the already pinned owner
    /// and exact independently selected file coordinates before local unlock or content reads.</summary>
    internal async Task<V8PinnedFileReader> OpenDeliveredRecipientFileAsync(V8ReceiverSlotsSession login,
        V8ReceivedKey received, V8ReceivedFileHint selected, V8PinnedReadScope expected,
        ReadOnlyMemory<byte> slotPassphrase, CancellationToken loginLifetime, CancellationToken ct = default, bool allowAuthenticatedRamCache = false)
    {
        RequireReceiverScope(login);
        if (received is null || selected is null || !ReferenceEquals(received.Login, login)
            || !loginLifetime.CanBeCanceled || expected?.File is not { } file
            || file.DeploymentId != login.DeploymentId || file.VolumeId != received.VolumeId
            || file.KeyEpoch != received.KeyEpoch || file.FileId != selected.FileId || file.FileId == Guid.Empty
            || expected.ContentGeneration != selected.ContentGeneration || expected.ContentGeneration < 1)
            throw new ArgumentException("A current recipient and exact file selection are required.");
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, loginLifetime);
        linked.Token.ThrowIfCancellationRequested();
        using var deadline = ReceiverDeadline(linked.Token);
        string path = FormattableString.Invariant(
            $"{ReceiverSlotsPath}/{received.Expected.SlotId:D}/volumes/{file.VolumeId:D}/files/{file.FileId:D}/owner-proof?epoch={file.KeyEpoch}&generation={expected.ContentGeneration}");
        using var request = CreateRequest(HttpMethod.Get, path);
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead,
            deadline.Token).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.OK) throw UnexpectedReceiverStatus(response.StatusCode);
        if (response.Headers.CacheControl?.NoStore != true)
            throw new InvalidDataException("The V8 owner proof response was not marked no-store.");
        var reply = await ReadReceiverJsonAsync<OwnerProofDelivery>(response, 12 * 1024,
            deadline.Token, V8PinnedDescriptorJson).ConfigureAwait(false);
        if (reply.Proof is null || reply.EncryptedMetadata is null)
            throw new InvalidDataException("The V8 owner proof response is incomplete.");
        deadline.Token.ThrowIfCancellationRequested();
        return await OpenOwnerSignedRecipientFileAsync(login, received, selected, expected,
            reply.Proof, reply.EncryptedMetadata, slotPassphrase.Span, loginLifetime, linked.Token, allowAuthenticatedRamCache).ConfigureAwait(false);
    }

    internal Task<V8PinnedFileReader> OpenSelectedRecipientFileAsync(V8ReceiverSlotsSession login,
        V8ReceivedKey received, V8ReceivedFileHint selected, V8PinnedReadScope independentlyVerifiedScope,
        ReadOnlyMemory<byte> verifiedEncryptedMetadata, ReadOnlySpan<byte> slotPassphrase,
        CancellationToken loginLifetime, CancellationToken ct = default, bool allowAuthenticatedRamCache = false)
    {
        ArgumentNullException.ThrowIfNull(selected);
        if (independentlyVerifiedScope?.File is not { } file || file.FileId != selected.FileId
            || independentlyVerifiedScope.ContentGeneration != selected.ContentGeneration)
            throw new ArgumentException("The selection does not match the independently verified file.");
        return OpenRecipientPinnedFileAsync(login, received, independentlyVerifiedScope, verifiedEncryptedMetadata,
            slotPassphrase, loginLifetime, ct, allowAuthenticatedRamCache);
    }

    /// <summary>Known-file, full-replacement adapter for the bounded V8 HTTPS read path.
    /// The caller must independently pin current scope and verify the authority's signed
    /// encrypted metadata before calling. These values cannot be sourced from the same
    /// descriptor response. The login lifetime must cover all reads.</summary>
    internal Task<V8PinnedFileReader> OpenRecipientPinnedFileAsync(V8ReceiverSlotsSession login,
        V8ReceivedKey received, V8PinnedReadScope expected, ReadOnlyMemory<byte> verifiedEncryptedMetadata,
        ReadOnlySpan<byte> slotPassphrase, CancellationToken loginLifetime, CancellationToken ct = default, bool allowAuthenticatedRamCache = false)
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
        string path = $"{ReceiverSlotsPath}/{received.Expected.SlotId:D}/volumes/{file.VolumeId:D}/files/{file.FileId:D}";
        return OpenPinnedPathAsync(path, () => RequireReceiverScope(login), expected, metadata, key, loginLifetime, ct, allowAuthenticatedRamCache);
    }

    internal Task<V8PinnedFileReader> OpenRecipientPinnedFileUsingGroupKeyAsync(V8ReceiverSlotsSession login,
        V8ReceivedKey received, V8PinnedReadScope expected, ReadOnlyMemory<byte> verifiedEncryptedMetadata,
        ReadOnlyMemory<byte> unlockedGroupKey, CancellationToken loginLifetime, CancellationToken ct = default,
        bool allowAuthenticatedRamCache = false)
    {
        RequireReceiverScope(login);
        ArgumentNullException.ThrowIfNull(received);
        if (!loginLifetime.CanBeCanceled || verifiedEncryptedMetadata.Length is < 1 or > V8SignedMetadataLimit
            || unlockedGroupKey.Length != 32 || expected?.File is not { } file || file.FileId == Guid.Empty
            || expected.ContentGeneration < 1 || !ReferenceEquals(received.Login, login)
            || file.DeploymentId != login.DeploymentId || file.VolumeId != received.VolumeId || file.KeyEpoch != received.KeyEpoch)
            throw new ArgumentException("A certified recipient file, unlocked group and active login are required.");
        ct.ThrowIfCancellationRequested();
        loginLifetime.ThrowIfCancellationRequested();
        string path = $"{ReceiverSlotsPath}/{received.Expected.SlotId:D}/volumes/{file.VolumeId:D}/files/{file.FileId:D}";
        return OpenPinnedPathAsync(path, () => RequireReceiverScope(login), expected, verifiedEncryptedMetadata.ToArray(),
            unlockedGroupKey.ToArray(), loginLifetime, ct, allowAuthenticatedRamCache);
    }

    internal async Task<bool> RevalidateRecipientPinnedDescriptorAsync(V8ReceiverSlotsSession login,
        V8ReceivedKey received, V8PinnedReadScope expected, ReadOnlyMemory<byte> verifiedEncryptedMetadata,
        CancellationToken loginLifetime, CancellationToken ct)
    {
        RequireReceiverScope(login);
        var file = expected.File;
        if (!loginLifetime.CanBeCanceled || verifiedEncryptedMetadata.Length is < 1 or > V8SignedMetadataLimit
            || file.FileId == Guid.Empty || expected.ContentGeneration < 1 || !ReferenceEquals(received.Login, login)
            || file.DeploymentId != login.DeploymentId || file.VolumeId != received.VolumeId || file.KeyEpoch != received.KeyEpoch)
            return false;

        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, loginLifetime);
        using var deadline = ReceiverDeadline(linked.Token);
        string path = FormattableString.Invariant(
            $"{ReceiverSlotsPath}/{received.Expected.SlotId:D}/volumes/{file.VolumeId:D}/files/{file.FileId:D}?epoch={file.KeyEpoch}&generation={expected.ContentGeneration}");
        using var request = CreatePinnedDescriptorRequest(path);
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead,
            deadline.Token).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.OK || response.Headers.CacheControl?.NoStore != true)
            return false;
        var wire = await ReadPinnedDescriptorAsync(response, deadline.Token).ConfigureAwait(false);
        deadline.Token.ThrowIfCancellationRequested();
        return wire.Scope == expected && wire.EncryptedMetadata is { } encrypted
            && CryptographicOperations.FixedTimeEquals(encrypted, verifiedEncryptedMetadata.Span);
    }

    internal Task<V8PinnedFileReader> OpenVerifiedOwnerPinnedFileAsync(V8OwnerVolumesSession login,
        V8PinnedReadScope expected, ReadOnlyMemory<byte> verifiedEncryptedMetadata, ReadOnlyMemory<byte> unlockedGroupKey,
        CancellationToken loginLifetime, CancellationToken ct = default, bool allowAuthenticatedRamCache = false)
    {
        RequireOwnerVolumesSession(login);
        if (expected?.File is not { } file || file.DeploymentId != login.DeploymentId
            || file.VolumeId == Guid.Empty || file.FileId == Guid.Empty || file.KeyEpoch < 1
            || expected.ContentGeneration < 1 || !loginLifetime.CanBeCanceled
            || unlockedGroupKey.Length != 32
            || verifiedEncryptedMetadata.Length is < 1 or > V8SignedMetadataLimit)
            throw new ArgumentException("A verified owner file and active login are required.");
        ct.ThrowIfCancellationRequested();
        loginLifetime.ThrowIfCancellationRequested();
        string path = $"{OwnerVolumesPath}{file.VolumeId:D}/files/{file.FileId:D}";
        return OpenPinnedPathAsync(path, () => RequireOwnerVolumesSession(login), expected,
            verifiedEncryptedMetadata.ToArray(), unlockedGroupKey.ToArray(), loginLifetime, ct, allowAuthenticatedRamCache);
    }

    // Internal bridge for the authenticated mounted owner writer only.
    // The reader remains bound to the exact verified predecessor and its
    // original authenticated fetch delegate; never widen recipient/public reads.
    internal ValueTask<int> ReadVerifiedOwnerWriterBaselineAsync(V8OwnerVolumesSession login,
        V8PinnedReadScope expected, V8PinnedFileReader reader, long offset, Memory<byte> destination, CancellationToken ct)
    {
        RequireOwnerVolumesSession(login);
        if (reader.Scope != expected || expected.File.DeploymentId != login.DeploymentId)
            throw new InvalidDataException("The writer baseline differs from the verified owner predecessor.");
        return reader.ReadWriterBaselineAsync(offset, destination, ct);
    }

    private async Task<V8PinnedFileReader> OpenPinnedPathAsync(string path, Action requireLogin,
        V8PinnedReadScope expected, byte[] metadata, byte[] groupKey, CancellationToken loginLifetime,
        CancellationToken ct, bool allowAuthenticatedRamCache = false)
    {
        try
        {
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, loginLifetime);
            using var deadline = ReceiverDeadline(linked.Token);
            var file = expected.File;
            string query = FormattableString.Invariant($"?epoch={file.KeyEpoch}&generation={expected.ContentGeneration}");
            using var request = CreatePinnedDescriptorRequest(path + query);
            const string leaseHeader = "X-Cista-V8-Read-Lease";
            bool requestOwnerLease = path.StartsWith(OwnerVolumesPath, StringComparison.Ordinal);
            if (requestOwnerLease) request.Headers.Add(leaseHeader, "open");
            using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead,
                deadline.Token).ConfigureAwait(false);
            if (response.StatusCode != HttpStatusCode.OK) throw UnexpectedStatus(response.StatusCode);
            if (response.Headers.CacheControl?.NoStore != true)
                throw new InvalidDataException("The V8 descriptor response was not marked no-store.");
            string? readLease = null;
            if (requestOwnerLease && response.Headers.TryGetValues(leaseHeader, out var leaseValues))
            {
                var values = leaseValues.Take(2).ToArray();
                if (values.Length != 1 || !Guid.TryParseExact(values[0], "N", out Guid lease) || lease == Guid.Empty)
                    throw new InvalidDataException("Invalid V8 owner read lease.");
                readLease = values[0];
            }
            var wire = await ReadPinnedDescriptorAsync(response, deadline.Token).ConfigureAwait(false);
            if (wire.Scope != expected || wire.EncryptedMetadata is not { } encrypted
                || !CryptographicOperations.FixedTimeEquals(encrypted, metadata)
                || wire.Chunks is not { Length: > 0 } chunks
                || chunks.Any(c => c is null || c.CiphertextLength < 1 || c.Revision < 0))
                throw new InvalidDataException("The V8 descriptor does not match verified metadata.");
            // Legacy full saves omit revision (zero). A differential descriptor
            // carries it explicitly; the independently authenticated layout digest
            // binds every revision before any body is consumed.
            var descriptor = V8ReadManifestCommitment.OpenVerifiedLayout(expected, encrypted, wire.Dek, groupKey,
                chunks.Select(c => new V8PinnedChunkMetadata(c.Ordinal, c.Revision, c.CiphertextSha256)).ToArray());
            ValidatePinnedBodyLengths(descriptor, chunks);
            deadline.Token.ThrowIfCancellationRequested();
            var reader = V8PinnedFileReader.Open(expected, descriptor, groupKey, FetchAsync, loginLifetime, allowAuthenticatedRamCache);
            try
            {
                // A caller may show an empty document without ever requesting bytes.
                if (reader.Length == 0)
                    await reader.ReadAsync(0, Memory<byte>.Empty, deadline.Token).ConfigureAwait(false);
                return reader;
            }
            catch { reader.Dispose(); throw; }

            async ValueTask<V8PinnedChunkReceipt> FetchAsync(V8PinnedChunkRequest selection, Memory<byte> body,
                CancellationToken stop)
            {
                requireLogin();
                if (selection.Scope != expected
                    || selection.Ordinal < 0 || selection.Ordinal >= chunks.Length
                    || selection.Revision != chunks[selection.Ordinal].Revision
                    || body.Length != selection.BodyLength || chunks[selection.Ordinal].CiphertextLength != body.Length)
                    throw new InvalidDataException("The V8 chunk request does not match the descriptor.");
                string ordinal = selection.Ordinal.ToString(CultureInfo.InvariantCulture);
                string generation = expected.ContentGeneration.ToString(CultureInfo.InvariantCulture);
                using var chunkDeadline = ReceiverDeadline(stop);
                using var chunkRequest = CreateRequest(HttpMethod.Get, path + "/chunks/" + ordinal + query);
                if (readLease is not null) chunkRequest.Headers.Add(leaseHeader, readLease);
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
                    || !HasSingleHeader(reply, "X-Cista-V8-Ordinal", ordinal)
                    || (selection.Revision != 0 || reply.Headers.Contains("X-Cista-V8-Revision"))
                        && !HasSingleHeader(reply, "X-Cista-V8-Revision", selection.Revision.ToString(CultureInfo.InvariantCulture)))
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

    private HttpRequestMessage CreatePinnedDescriptorRequest(string path)
    {
        var request = CreateRequest(HttpMethod.Get, path);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(V8CompactPinnedWire.MediaType));
        return request;
    }

    private static async Task<V8PinnedDescriptorWire> ReadPinnedDescriptorAsync(HttpResponseMessage response, CancellationToken ct)
    {
        if (string.Equals(response.Content.Headers.ContentType?.MediaType, V8CompactPinnedWire.MediaType, StringComparison.OrdinalIgnoreCase))
        {
            using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            var decoded = await V8CompactPinnedWire.ReadAsync(stream, response.Content.Headers.ContentLength, ct).ConfigureAwait(false);
            return new(decoded.Header.Scope, decoded.Header.EncryptedMetadata, decoded.Header.Dek,
                decoded.Rows);
        }
        // Compatibility with old JSON-only servers; do not relax the old wire bound.
        return await ReadReceiverJsonAsync<V8PinnedDescriptorWire>(response, V8PinnedDescriptorLimit, ct, V8PinnedDescriptorJson).ConfigureAwait(false);
    }

    private static void ValidatePinnedBodyLengths(V8AuthenticatedFileReadDescriptor layout, V8CompactPinnedRow[] chunks)
    {
        for (int i = 0; i < chunks.Length; i++)
        {
            long plaintext = Math.Min(layout.ChunkSize, layout.PlaintextLength - (long)i * layout.ChunkSize);
            long expected = plaintext + CistaNAS.Shared.Crypto.E2eeCrypto.ChunkOverhead + (i == 0 ? CistaNAS.Shared.Crypto.E2eeCrypto.SaltSize : 0);
            if (chunks[i].CiphertextLength != expected)
                throw new InvalidDataException("The V8 manifest ciphertext length disagrees with authenticated geometry.");
        }
    }

    private static bool HasSingleHeader(HttpResponseMessage response, string header, string expected)
        => response.Headers.TryGetValues(header, out var values) && values.SequenceEqual([expected], StringComparer.Ordinal);

    private sealed record V8PinnedDescriptorWire(V8PinnedReadScope Scope, byte[] EncryptedMetadata,
        V8FileDekRecord Dek, V8CompactPinnedRow[] Chunks);
}
