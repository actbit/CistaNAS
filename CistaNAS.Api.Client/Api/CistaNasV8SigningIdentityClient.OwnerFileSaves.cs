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
    internal Task<bool> IsOwnerFileSaveAvailableAsync(V8OwnerVolumesSession login, CancellationToken ct)
        => HasOwnerSaveCapabilityAsync(login, "file-save-capability", "owner-save-v1", ct);

    internal Task<bool> IsSignedOwnerFileSaveAvailableAsync(V8OwnerVolumesSession login, CancellationToken ct)
        => HasOwnerSaveCapabilityAsync(login, "signed-file-save-capability", "owner-save-v2-signed", ct);

    internal Task<bool> IsNamedOwnerRootSaveAvailableAsync(V8OwnerVolumesSession login, CancellationToken ct)
        => HasOwnerSaveCapabilityAsync(login, "named-file-save-capability", "owner-save-v3-named-root", ct);

    internal Task<bool> IsNamedOwnerChildSaveAvailableAsync(V8OwnerVolumesSession login, CancellationToken ct)
        => HasOwnerSaveCapabilityAsync(login, "named-child-file-save-capability", "owner-save-v4-named-root-child", ct);

    internal Task<bool> IsNamedOwnerDeeperSaveAvailableAsync(V8OwnerVolumesSession login, CancellationToken ct)
        => HasOwnerSaveCapabilityAsync(login, "named-deeper-file-save-capability", "owner-save-v5-named-child-directory-file", ct);

    internal Task<bool> IsNamedOwnerNestedSaveAvailableAsync(V8OwnerVolumesSession login, CancellationToken ct)
        => HasOwnerSaveCapabilityAsync(login, "named-nested-file-save-capability", "owner-save-v6-named-nested", ct);

    private async Task<bool> HasOwnerSaveCapabilityAsync(V8OwnerVolumesSession login, string path, string capability,
        CancellationToken ct)
    {
        RequireOwnerVolumesSession(login);
        using var deadline = ReceiverDeadline(ct);
        using var request = CreateRequest(HttpMethod.Head, OwnerVolumesPath + path);
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead,
            deadline.Token).ConfigureAwait(false);
        return response.StatusCode == HttpStatusCode.NoContent
            && response.Headers.CacheControl?.NoStore == true
            && response.Headers.TryGetValues("X-CistaNAS-V8-Owner-Save-Capability", out var values)
            && values.SequenceEqual([capability], StringComparer.Ordinal);
    }

    private const int MaxOwnerSaveChunks = 4;
    private const int MaxOwnerSaveChunkBytes = 1024 * 1024;
    private const int MaxOwnerSaveMetadata = 65_536;

    private sealed record FileSavePlan(long ExpectedGeneration, int[] CiphertextLengths,
        byte[] EncryptedMetadata, V8FileDekRecord Dek);
    private sealed record SignedFileSavePlan(long ExpectedGeneration, int[] CiphertextLengths,
        byte[] EncryptedMetadata, V8FileDekRecord Dek, V8ConferredFileProof OwnerProof);
    private sealed record NamedFileSavePlan(long ExpectedGeneration, int[] CiphertextLengths,
        byte[] EncryptedMetadata, V8FileDekRecord Dek, V8ConferredFileProof OwnerProof,
        V8AuthenticatedNamespaceRecord NamespaceRecord);
    private sealed record NamedFileSaveCommit(NamedFileSavePlan Plan, FileSaveChunk[] Chunks);
    private sealed record SignedFileSaveCommit(SignedFileSavePlan Plan, FileSaveChunk[] Chunks);
    private sealed record FileSaveChunk(int Ordinal, int Length, byte[] Sha256);
    private sealed record FileSaveCommit(FileSavePlan Plan, FileSaveChunk[] Chunks);
    internal sealed record OwnerFileSaveReceipt([property: JsonRequired] long Generation, [property: JsonRequired] bool Replay);
    internal sealed record ConfirmedOwnerFileSave(OwnerFileSaveDraft Draft, OwnerFileSaveReceipt Receipt);
    internal sealed record SignedOwnerFileMetadata(V8ConferredFileProof Proof, byte[] EncryptedMetadata);

    /// <summary>Retains only owned ciphertext and the exact request bodies for explicit retries.
    /// Never use across a re-login, different origin or a newer file generation.</summary>
    internal sealed class OwnerFileSaveDraft
    {
        private readonly byte[][] _chunks;
        private readonly string[] _digests;
        private readonly byte[] _admission;
        private readonly byte[] _commit;

        internal OwnerFileSaveDraft(V8OwnerVolumesSession session, V8FileDekContext file, Guid saveId,
            long expectedGeneration, byte[][] chunks, string[] digests, byte[] admission, byte[] commit, bool signed = false, bool named = false, bool namedChild = false, bool namedDeeper = false, bool namedNested = false)
            => (Session, File, SaveId, ExpectedGeneration, _chunks, _digests, _admission, _commit, IsAtomicSigned, IsNamed, IsNamedChild, IsNamedDeeper, IsNamedNested) =
                (session, file, saveId, expectedGeneration, chunks, digests, admission, commit, signed, named, namedChild, namedDeeper, namedNested);

        internal V8OwnerVolumesSession Session { get; }
        internal V8FileDekContext File { get; }
        internal Guid SaveId { get; }
        internal long ExpectedGeneration { get; }
        internal int ChunkCount => _chunks.Length;
        internal bool IsAtomicSigned { get; }
        internal bool IsNamed { get; }
        internal bool IsNamedChild { get; }
        internal bool IsNamedDeeper { get; }
        internal bool IsNamedNested { get; }

        internal OwnerFileSaveDraft WithLocalSignature(ReadOnlySpan<byte> passphrase, CancellationToken lifetime,
            V8AuthenticatedNamespaceRecord? nameRecord = null, bool deeper = false, bool nested = false)
        {
            if (IsAtomicSigned) throw new InvalidOperationException("Do not re-sign a frozen V8 save.");
            var frozen = JsonSerializer.Deserialize<FileSaveCommit>(_commit, OwnerVolumeJson)
                ?? throw new InvalidDataException("Missing original V8 save intent.");
            if (frozen.Plan.ExpectedGeneration != ExpectedGeneration)
                throw new InvalidDataException("The V8 save intent does not match its original generation.");
            var proof = V8CommunicationIdentity.SignFileProof(passphrase, Session.SigningSalt,
                Session.SigningDerivationVersion, Session.DeploymentId, Session.Pin,
                new(File, ExpectedGeneration + 1), frozen.Plan.EncryptedMetadata);
            lifetime.ThrowIfCancellationRequested();
            if (nameRecord is { Mutation: var mutation })
            {
                if (ExpectedGeneration != 0 || mutation.ParentNodeId == Guid.Empty || (deeper || nested) && mutation.ParentNodeId is null || deeper && nested
                    || mutation.DeploymentId != File.DeploymentId || mutation.VolumeId != File.VolumeId
                    || mutation.FileId != File.FileId || mutation.KeyEpoch != File.KeyEpoch || mutation.OperationId != SaveId
                    || mutation.NodeRevision != 1 || mutation.ContentGeneration != 1 || nameRecord.OwnerId != Session.OwnerId)
                    throw new ArgumentException("A named save requires the exact frozen first-generation scope.");
                var namedPlan = new NamedFileSavePlan(ExpectedGeneration, frozen.Plan.CiphertextLengths,
                    frozen.Plan.EncryptedMetadata, frozen.Plan.Dek, proof, nameRecord);
                return new(Session, File, SaveId, ExpectedGeneration, _chunks, _digests,
                    JsonSerializer.SerializeToUtf8Bytes(namedPlan, OwnerVolumeJson),
                    JsonSerializer.SerializeToUtf8Bytes(new NamedFileSaveCommit(namedPlan, frozen.Chunks), OwnerVolumeJson),
                    signed: true, named: true, namedChild: mutation.ParentNodeId is not null, namedDeeper: deeper, namedNested: nested);
            }
            var plan = new SignedFileSavePlan(ExpectedGeneration, frozen.Plan.CiphertextLengths,
                frozen.Plan.EncryptedMetadata, frozen.Plan.Dek, proof);
            return new(Session, File, SaveId, ExpectedGeneration, _chunks, _digests,
                JsonSerializer.SerializeToUtf8Bytes(plan, OwnerVolumeJson),
                JsonSerializer.SerializeToUtf8Bytes(new SignedFileSaveCommit(plan, frozen.Chunks), OwnerVolumeJson),
                signed: true);
        }

        internal string Digest(int ordinal) => _digests[ordinal];
        internal HttpContent Admission() => Content(_admission, "application/json");
        internal HttpContent Commit() => Content(_commit, "application/json");
        internal HttpContent Chunk(int ordinal) => Content(_chunks[ordinal], "application/octet-stream");

        private static HttpContent Content(byte[] bytes, string type)
        {
            var content = new ByteArrayContent(bytes);
            content.Headers.ContentType = new MediaTypeHeaderValue(type);
            return content;
        }
    }

    /// <summary>Small full replacement only. The caller prepares ciphertext and its authenticated
    /// manifest locally before admission. No group key, plaintext or password is retained here.</summary>
    internal OwnerFileSaveDraft PrepareOwnerFileSave(V8OwnerVolumesSession login, V8FileDekContext file, Guid saveId,
        long expectedGeneration, ReadOnlyMemory<byte> encryptedMetadata, V8FileDekRecord dek,
        IReadOnlyList<byte[]> ciphertextChunks)
    {
        ArgumentNullException.ThrowIfNull(file);
        ArgumentNullException.ThrowIfNull(ciphertextChunks);
        var scope = GetExpectedOwnerScope(login, file.VolumeId);
        if (file.DeploymentId != scope.DeploymentId || file.KeyEpoch != scope.KeyEpoch
            || file.FileId == Guid.Empty || saveId == Guid.Empty || expectedGeneration is < 0 or long.MaxValue
            || encryptedMetadata.Length is < 1 or > MaxOwnerSaveMetadata
            || !V8FileDekRecords.MatchesForStorage(dek, file)
            || ciphertextChunks.Count is < 1 or > MaxOwnerSaveChunks)
            throw new ArgumentException("The V8 save must match a bounded, pinned owner file.");
        int count = ciphertextChunks.Count;
        byte[][] owned = new byte[count][];
        var manifest = new FileSaveChunk[count];
        var hex = new string[count];
        for (int ordinal = 0; ordinal < count; ordinal++)
        {
            var body = ciphertextChunks[ordinal];
            if (body is not { Length: >= 1 and <= MaxOwnerSaveChunkBytes })
                throw new ArgumentException("The V8 ciphertext chunk exceeds its admitted bounds.");
            owned[ordinal] = body.ToArray();
            var digest = SHA256.HashData(owned[ordinal]);
            manifest[ordinal] = new(ordinal, body.Length, digest);
            hex[ordinal] = Convert.ToHexString(digest);
        }
        var plan = new FileSavePlan(expectedGeneration, manifest.Select(c => c.Length).ToArray(),
            encryptedMetadata.ToArray(), dek with { EncodedEnvelope = dek.EncodedEnvelope.ToArray() });
        return new(login, file, saveId, expectedGeneration, owned, hex,
            JsonSerializer.SerializeToUtf8Bytes(plan, OwnerVolumeJson),
            JsonSerializer.SerializeToUtf8Bytes(new FileSaveCommit(plan, manifest), OwnerVolumeJson));
    }

    internal OwnerFileSaveDraft SignPreparedOwnerFileSave(V8OwnerVolumesSession login, OwnerFileSaveDraft draft,
        ReadOnlySpan<byte> communicationPassphrase, CancellationToken loginLifetime)
    {
        CheckOwnerSave(login, draft, loginLifetime);
        loginLifetime.ThrowIfCancellationRequested();
        return draft.WithLocalSignature(communicationPassphrase, loginLifetime);
    }

    internal Task BeginOwnerFileSaveAsync(V8OwnerVolumesSession login, OwnerFileSaveDraft draft,
        CancellationToken loginLifetime, CancellationToken ct = default)
        => SendOwnerSaveWriteAsync(login, draft, null, loginLifetime, ct);

    internal Task StageOwnerFileChunkAsync(V8OwnerVolumesSession login, OwnerFileSaveDraft draft, int ordinal,
        CancellationToken loginLifetime, CancellationToken ct = default)
        => SendOwnerSaveWriteAsync(login, draft, ordinal, loginLifetime, ct);

    /// <summary>Explicitly retry this phase with the same draft if its response was lost.</summary>
    internal async Task<OwnerFileSaveReceipt> CommitOwnerFileSaveAsync(V8OwnerVolumesSession login,
        OwnerFileSaveDraft draft, CancellationToken loginLifetime, CancellationToken ct = default)
    {
        var path = CheckOwnerSave(login, draft, loginLifetime);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(loginLifetime, ct);
        linked.Token.ThrowIfCancellationRequested();
        using var deadline = ReceiverDeadline(linked.Token);
        using var request = CreateRequest(HttpMethod.Post, path + "/commit" + Epoch(draft));
        request.Content = draft.Commit();
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead,
            deadline.Token).ConfigureAwait(false);
        RequireOwnerSaveResponse(response, HttpStatusCode.OK);
        var receipt = await ReadOwnerVolumeJsonAsync<OwnerFileSaveReceipt>(response, deadline.Token).ConfigureAwait(false);
        deadline.Token.ThrowIfCancellationRequested();
        if (receipt.Generation != draft.ExpectedGeneration + 1)
            throw new InvalidDataException("The V8 save receipt does not match the expected generation.");
        return receipt;
    }

    // This operation never trusts a caller-provided descriptor to certify a save. The
    // validated receipt comes from idempotent commit of the original exact draft.
    internal async Task<ConfirmedOwnerFileSave> ConfirmOwnerFileSaveAsync(V8OwnerVolumesSession login,
        OwnerFileSaveDraft draft, CancellationToken loginLifetime, CancellationToken ct = default)
    {
        var receipt = await CommitOwnerFileSaveAsync(login, draft, loginLifetime, ct).ConfigureAwait(false);
        return new(draft, receipt);
    }

    internal SignedOwnerFileMetadata SignConfirmedOwnerFileMetadata(V8OwnerVolumesSession login,
        ConfirmedOwnerFileSave confirmed, ReadOnlySpan<byte> communicationPassphrase, CancellationToken loginLifetime)
    {
        ArgumentNullException.ThrowIfNull(confirmed);
        CheckOwnerSave(login, confirmed.Draft, loginLifetime);
        loginLifetime.ThrowIfCancellationRequested();
        if (confirmed.Draft.IsAtomicSigned || confirmed.Receipt.Generation != confirmed.Draft.ExpectedGeneration + 1)
            throw new InvalidDataException("The confirmed generation does not match this save.");
        // Admission() contains the locally frozen bytes this exact operation sent. It
        // cannot be replaced with metadata fetched later from the server.
        using var admission = confirmed.Draft.Admission();
        var encoded = admission.ReadAsStream();
        var plan = JsonSerializer.Deserialize<FileSavePlan>(encoded, OwnerVolumeJson)
            ?? throw new InvalidDataException("Missing local confirmed V8 save plan.");
        var proof = V8CommunicationIdentity.SignFileProof(communicationPassphrase, login.SigningSalt,
            login.SigningDerivationVersion, login.DeploymentId, login.Pin,
            new(confirmed.Draft.File, confirmed.Receipt.Generation), plan.EncryptedMetadata);
        loginLifetime.ThrowIfCancellationRequested();
        return new(proof, plan.EncryptedMetadata);
    }

    internal async Task PublishConfirmedOwnerFileProofAsync(V8OwnerVolumesSession login,
        ConfirmedOwnerFileSave confirmed, SignedOwnerFileMetadata signed, CancellationToken loginLifetime,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(confirmed);
        ArgumentNullException.ThrowIfNull(signed);
        CheckOwnerSave(login, confirmed.Draft, loginLifetime);
        var file = confirmed.Draft.File;
        if (confirmed.Draft.IsAtomicSigned || signed.Proof.Scope != new V8PinnedReadScope(file, confirmed.Receipt.Generation)
            || signed.Proof.OwnerId != login.OwnerId || signed.Proof.Signature?.Length != 3309
            || signed.Proof.EncryptedMetadataSha256?.Length != 32)
            throw new ArgumentException("The V8 file proof is not for this acknowledged owner save.");
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(loginLifetime, ct);
        linked.Token.ThrowIfCancellationRequested();
        using var deadline = ReceiverDeadline(linked.Token);
        string route = FormattableString.Invariant(
            $"{OwnerVolumesPath}{file.VolumeId:D}/files/{file.FileId:D}/owner-proof?epoch={file.KeyEpoch}&generation={confirmed.Receipt.Generation}");
        using var request = CreateRequest(HttpMethod.Put, route);
        request.Content = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(signed.Proof, OwnerVolumeJson));
        request.Content.Headers.ContentType = new("application/json");
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead,
            deadline.Token).ConfigureAwait(false);
        RequireOwnerSaveResponse(response, HttpStatusCode.NoContent);
        deadline.Token.ThrowIfCancellationRequested();
    }

    private async Task SendOwnerSaveWriteAsync(V8OwnerVolumesSession login, OwnerFileSaveDraft draft,
        int? ordinal, CancellationToken loginLifetime, CancellationToken ct)
    {
        var path = CheckOwnerSave(login, draft, loginLifetime);
        if (ordinal is int position && (position < 0 || position >= draft.ChunkCount))
            throw new ArgumentOutOfRangeException(nameof(ordinal));
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(loginLifetime, ct);
        linked.Token.ThrowIfCancellationRequested();
        using var deadline = ReceiverDeadline(linked.Token);
        using var request = CreateRequest(HttpMethod.Put, ordinal is int index
            ? $"{path}/chunks/{index.ToString(CultureInfo.InvariantCulture)}{Epoch(draft)}&sha256={draft.Digest(index)}"
            : path + "/admission" + Epoch(draft));
        request.Content = ordinal is int chunk ? draft.Chunk(chunk) : draft.Admission();
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead,
            deadline.Token).ConfigureAwait(false);
        RequireOwnerSaveResponse(response, HttpStatusCode.NoContent);
        deadline.Token.ThrowIfCancellationRequested();
    }

    private string CheckOwnerSave(V8OwnerVolumesSession login, OwnerFileSaveDraft draft, CancellationToken lifetime)
    {
        RequireOwnerVolumesSession(login);
        ArgumentNullException.ThrowIfNull(draft);
        if (!ReferenceEquals(login, draft.Session) || !lifetime.CanBeCanceled)
            throw new ArgumentException("The V8 draft requires its original live owner login.");
        string family = draft.IsNamedNested ? "named-nested-saves" : draft.IsNamedDeeper ? "named-deeper-saves" : draft.IsNamedChild ? "named-child-saves" : draft.IsNamed ? "named-saves" : draft.IsAtomicSigned ? "signed-saves" : "saves";
        return $"{OwnerVolumesPath}{draft.File.VolumeId:D}/files/{draft.File.FileId:D}/{family}/{draft.SaveId:D}";
    }

    private static string Epoch(OwnerFileSaveDraft draft) =>
        "?epoch=" + draft.File.KeyEpoch.ToString(CultureInfo.InvariantCulture);

    private static void RequireOwnerSaveResponse(HttpResponseMessage response, HttpStatusCode status)
    {
        if (response.StatusCode != status) throw UnexpectedStatus(response.StatusCode);
        if (response.Headers.CacheControl?.NoStore != true)
            throw new InvalidDataException("The V8 owner save response was not marked no-store.");
    }
}
