using System.Security.Cryptography;
using System.Text.Json;

namespace CistaNAS.Shared.Crypto.V8;

/// <summary>Private bounded differential replacement of a verified consecutive
/// layout. The client never supplies a storage key. Only changed ciphertext is
/// retained in this bounded draft; unchanged hashes/revisions are copied from
/// the authenticated baseline. Not a normal wire or public writer yet.</summary>
internal sealed record V8DeltaChunk(int Ordinal, int Revision, int CiphertextLength,
    string CiphertextSha256, bool Changed);
// No per-chunk hashes are supplied at the capacity reservation step.
internal sealed record V8DeltaDraftPlan(V8PinnedReadScope Target, Guid SaveId, Guid BaselineSaveId,
    long Length, int ChunkBytes, IReadOnlyList<int> ChangedOrdinals, long ReservedCiphertextBytes);
internal sealed record V8DeltaIntent(V8PinnedReadScope Target, Guid SaveId, Guid BaselineSaveId,
    long Length, int ChunkBytes, V8FileDekRecord Dek, byte[] EncryptedMetadata,
    V8ConferredFileProof OwnerProof, IReadOnlyList<V8DeltaChunk> Chunks);
internal sealed record V8DeltaPreparedSave(V8DeltaIntent Intent, IReadOnlyDictionary<int, byte[]> ChangedCiphertext) : IDisposable
{
    public void Dispose()
    {
        foreach (var body in ChangedCiphertext.Values) CryptographicOperations.ZeroMemory(body);
    }
}

internal static class V8DeltaSavePreparation
{
    internal const int ChunkBytes = 1024 * 1024;
    internal const int MaxChunks = 32;
    internal const int DefaultRetainedAdmissions = 32;
    internal const int MaxRetainedAdmissions = 256;
    internal const long MaxGeneration = 2 + MaxRetainedAdmissions;
    internal const long MaxLength = (long)ChunkBytes * MaxChunks; // Existing admission default.
    internal const int MaxSupportedChunks = V8PinnedFileReader.MaxManifestChunks;
    internal const long MaxSupportedLength = (long)ChunkBytes * MaxSupportedChunks;
    internal const int DefaultRetainedManifestRows = MaxChunks * DefaultRetainedAdmissions;
    internal const int MaxRetainedManifestRows = 2 * MaxSupportedChunks;
    internal const int DefaultChangedChunks = 16;
    internal const int MaxSupportedChangedChunks = 128;
    internal const long MaxChangedCiphertextBytes = (long)DefaultChangedChunks * ChunkBytes + DefaultChangedChunks * E2eeCrypto.ChunkOverhead + E2eeCrypto.SaltSize;
    internal const long MaxSupportedChangedCiphertextBytes = (long)MaxSupportedChangedChunks * ChunkBytes + MaxSupportedChangedChunks * E2eeCrypto.ChunkOverhead + E2eeCrypto.SaltSize;
    internal const long DefaultRetainedChangedBytes = 2 * MaxChangedCiphertextBytes;
    internal const long MaxRetainedChangedBytes = 2 * MaxSupportedChangedCiphertextBytes;

    internal static int RevisionForChange(long targetGeneration, bool existed)
        => targetGeneration == 3 ? (existed ? 1 : 0) : checked((int)(targetGeneration - 2));

    internal static bool ValidRetainedGeometry(IEnumerable<long> lengths, int maxRows = MaxRetainedManifestRows)
    {
        if (maxRows < 0 || maxRows > MaxRetainedManifestRows) return false;
        long total = 0;
        foreach (long length in lengths)
        {
            if (length is < 0 or > MaxSupportedLength) return false;
            total += ChunkCount(length);
            if (total > maxRows) return false;
        }
        return true;
    }

    internal static int ChunkCount(long length) => checked((int)Math.Max(1L, (length + ChunkBytes - 1) / ChunkBytes));
    internal static int PlainLength(long length, int ordinal)
        => checked((int)Math.Min(ChunkBytes, Math.Max(0, length - (long)ordinal * ChunkBytes)));
    internal static int BodyLength(long length, int ordinal)
        => PlainLength(length, ordinal) + E2eeCrypto.ChunkOverhead + (ordinal == 0 ? E2eeCrypto.SaltSize : 0);

    internal static V8DeltaDraftPlan CreateDraftPlan(V8PinnedReadScope target, Guid baselineSaveId, Guid saveId,
        long baselineLength, long length, IReadOnlyCollection<int> changedOrdinals, long maxLength = MaxLength, int maxChangedChunks = DefaultChangedChunks)
    {
        ArgumentNullException.ThrowIfNull(changedOrdinals);
        if (target is not { File: { } file } || target.ContentGeneration is < 3 or > MaxGeneration
            || file.DeploymentId == Guid.Empty || file.VolumeId == Guid.Empty || file.FileId == Guid.Empty || file.KeyEpoch < 1
            || baselineSaveId == Guid.Empty || saveId == Guid.Empty || saveId == baselineSaveId
            || maxLength is <= 0 or > MaxSupportedLength
            || baselineLength < 0 || baselineLength > maxLength || length < 0 || length > maxLength
            || maxChangedChunks is < 1 or > MaxSupportedChangedChunks
            || changedOrdinals.Count > maxChangedChunks)
            throw new InvalidDataException("Invalid bounded differential pre-admission geometry.");
        var changed = changedOrdinals.ToHashSet();
        int count = ChunkCount(length);
        if (changed.Count != changedOrdinals.Count || changed.Any(x => x < 0 || x >= count)
            || changed.Count > maxChangedChunks || changed.Count == 0 && length == baselineLength)
            throw new InvalidDataException("A bounded nonempty logical differential is required.");
        long cost = changed.Sum(i => (long)BodyLength(length, i));
        if (cost > (long)maxChangedChunks * (ChunkBytes + E2eeCrypto.ChunkOverhead) + E2eeCrypto.SaltSize) throw new InvalidDataException("Changed ciphertext exceeds the private bound.");
        for (int ordinal = 0; ordinal < count; ordinal++)
            if (!changed.Contains(ordinal) && (ordinal >= ChunkCount(baselineLength)
                || PlainLength(length, ordinal) != PlainLength(baselineLength, ordinal)))
                throw new InvalidDataException("A new or boundary-resized ordinal requires explicit changed plaintext.");
        return new(target, saveId, baselineSaveId, length, ChunkBytes, Array.AsReadOnly(changed.Order().ToArray()), cost);
    }

    internal static async Task<V8DeltaPreparedSave> PrepareAsync(V8AuthenticatedFileReadDescriptor baseline,
        Guid baselineSaveId, Guid saveId, long length, IReadOnlyCollection<int> changedOrdinals,
        Func<int, int, CancellationToken, ValueTask<byte[]>> readChangedPlaintext, byte[] groupKey,
        V8SlotSignerPin owner, ReadOnlyMemory<byte> communicationPassphrase, ReadOnlyMemory<byte> signingSalt,
        int signingVersion, CancellationToken ct = default, long maxLength = MaxLength)
    {
        var bodies = new Dictionary<int, byte[]>();
        try
        {
            var intent = await PrepareStreamingAsync(baseline, baselineSaveId, saveId, length, changedOrdinals,
                readChangedPlaintext, (chunk, body, _) =>
                {
                    bodies.Add(chunk.Ordinal, body.ToArray());
                    return ValueTask.CompletedTask;
                }, groupKey, owner, communicationPassphrase, signingSalt, signingVersion, ct, maxLength: maxLength).ConfigureAwait(false);
            return new(intent, new System.Collections.ObjectModel.ReadOnlyDictionary<int, byte[]>(bodies));
        }
        catch
        {
            foreach (var body in bodies.Values) CryptographicOperations.ZeroMemory(body);
            throw;
        }
    }

    // Finish each exact-body acknowledgement (including retries) before reading
    // the next plaintext. An uncertain exhausted retry stops the draft; never
    // re-encrypt under the same operation ID and a different fresh nonce.
    internal static async Task<V8DeltaIntent> PrepareStreamingAsync(V8AuthenticatedFileReadDescriptor baseline,
        Guid baselineSaveId, Guid saveId, long length, IReadOnlyCollection<int> changedOrdinals,
        Func<int, int, CancellationToken, ValueTask<byte[]>> readChangedPlaintext,
        Func<V8DeltaChunk, ReadOnlyMemory<byte>, CancellationToken, ValueTask> acknowledgeChangedCiphertext,
        byte[] groupKey, V8SlotSignerPin owner, ReadOnlyMemory<byte> communicationPassphrase,
        ReadOnlyMemory<byte> signingSalt, int signingVersion, CancellationToken ct = default,
        Func<V8DeltaDraftPlan, CancellationToken, ValueTask>? reserve = null, long maxLength = MaxLength, int maxChangedChunks = DefaultChangedChunks,
        V8CommunicationIdentity.ScopedSigner? signer = null)
    {
        ArgumentNullException.ThrowIfNull(acknowledgeChangedCiphertext);
        ArgumentNullException.ThrowIfNull(baseline);
        ArgumentNullException.ThrowIfNull(changedOrdinals);
        ArgumentNullException.ThrowIfNull(readChangedPlaintext);
        if (baseline.Scope.ContentGeneration is < 2 or >= MaxGeneration || baselineSaveId == Guid.Empty || saveId == Guid.Empty
            || saveId == baselineSaveId || baseline.ChunkSize != ChunkBytes
            || maxLength is <= 0 or > MaxSupportedLength
            || baseline.PlaintextLength < 0 || baseline.PlaintextLength > maxLength
            || length < 0 || length > maxLength || baseline.Chunks.Count != ChunkCount(baseline.PlaintextLength)
            || baseline.Chunks.Where((r, i) => r.Ordinal != i || r.Revision < 0 || r.Revision > baseline.Scope.ContentGeneration - 2).Any())
            throw new ArgumentException("A bounded differential candidate requires an authenticated previous layout.");
        var target = new V8PinnedReadScope(baseline.Scope.File, checked(baseline.Scope.ContentGeneration + 1));
        if (signer is not null && !signer.IsBoundTo(target.File.DeploymentId, owner))
            throw new CryptographicException("The V8 signing scope changed.");
        var plan = CreateDraftPlan(target, baselineSaveId, saveId, baseline.PlaintextLength, length, changedOrdinals, maxLength, maxChangedChunks);
        var changed = plan.ChangedOrdinals.ToHashSet();
        int count = ChunkCount(length);
        ct.ThrowIfCancellationRequested();
        byte[] salt = Convert.FromHexString(baseline.FileSaltHex);
        byte[] dek = V8FileDekRecords.Unwrap(baseline.FileDek, groupKey, target.File);
        try
        {
            if (reserve is not null)
            {
                if (signer is null)
                {
                    byte[] publicKey = V8CommunicationIdentity.DerivePublicKey(communicationPassphrase.Span,
                        signingSalt.Span, signingVersion, target.File.DeploymentId, owner.UserId);
                    if (!string.Equals(V8SlotSignatures.GetFingerprint(publicKey), owner.Fingerprint, StringComparison.OrdinalIgnoreCase))
                        throw new CryptographicException("The communication password does not match the enrolled owner.");
                }
                ct.ThrowIfCancellationRequested();
                await reserve(plan, ct).ConfigureAwait(false);
            }
            ct.ThrowIfCancellationRequested();
            var chunks = new V8DeltaChunk[count];
            for (int ordinal = 0; ordinal < count; ordinal++)
            {
                ct.ThrowIfCancellationRequested();
                if (!changed.Contains(ordinal))
                {
                    var prior = baseline.Chunks[ordinal];
                    chunks[ordinal] = new(ordinal, prior.Revision, BodyLength(length, ordinal), prior.CiphertextSha256, false);
                    continue;
                }
                // Preserve G3's established format. Thereafter a generation-derived
                // revision floor advances even when an ordinal was removed and later
                // reintroduced; it cannot reuse a historical ordinal revision.
                int revision = RevisionForChange(target.ContentGeneration, ordinal < baseline.Chunks.Count);
                int required = PlainLength(length, ordinal);
                byte[] plain = await readChangedPlaintext(ordinal, required, ct).ConfigureAwait(false);
                byte[] body;
                try
                {
                    if (plain.Length != required) throw new InvalidDataException("Changed plaintext length mismatch.");
                    body = E2eeCrypto.EncryptChunk(plain, dek, ordinal, salt, ordinal == 0, revision,
                        algorithm: "chacha20-poly1305");
                }
                finally { CryptographicOperations.ZeroMemory(plain); }
                try
                {
                    var chunk = new V8DeltaChunk(ordinal, revision, body.Length, Convert.ToHexString(SHA256.HashData(body)), true);
                    ct.ThrowIfCancellationRequested();
                    await acknowledgeChangedCiphertext(chunk, body, ct).ConfigureAwait(false);
                    ct.ThrowIfCancellationRequested();
                    chunks[ordinal] = chunk;
                }
                finally { CryptographicOperations.ZeroMemory(body); }
            }
            ct.ThrowIfCancellationRequested();
            var layout = V8ReadManifestCommitment.Create(target, length, ChunkBytes, baseline.FileSaltHex,
                chunks.Select(c => new V8PinnedChunkMetadata(c.Ordinal, c.Revision, c.CiphertextSha256)).ToArray());
            byte[] clear = JsonSerializer.SerializeToUtf8Bytes(layout);
            byte[] metadata;
            try
            {
                // Existing format retains the distinct metadata ordinal, with
                // fresh random AEAD nonce and exact generation in the signed layout.
                metadata = E2eeCrypto.EncryptChunk(clear, dek, int.MaxValue, [], false, algorithm: "chacha20-poly1305");
            }
            finally { CryptographicOperations.ZeroMemory(clear); }
            var proof = signer is null ? V8CommunicationIdentity.SignFileProof(communicationPassphrase.Span, signingSalt.Span,
                signingVersion, target.File.DeploymentId, owner, target, metadata)
                : signer.SignFileProof(target.File.DeploymentId, owner, target, metadata);
            return new V8DeltaIntent(target, saveId, baselineSaveId, length, ChunkBytes,
                baseline.FileDek with { EncodedEnvelope = baseline.FileDek.EncodedEnvelope.ToArray() }, metadata, proof,
                Array.AsReadOnly(chunks));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
            CryptographicOperations.ZeroMemory(salt);
        }
    }
}
