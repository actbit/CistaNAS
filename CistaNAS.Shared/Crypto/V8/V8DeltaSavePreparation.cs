using System.Security.Cryptography;
using System.Text.Json;

namespace CistaNAS.Shared.Crypto.V8;

/// <summary>Private bounded differential replacement of a verified consecutive
/// layout. The client never supplies a storage key. Only changed ciphertext is
/// retained in this bounded draft; unchanged hashes/revisions are copied from
/// the authenticated baseline. Not a normal wire or public writer yet.</summary>
internal sealed record V8DeltaChunk(int Ordinal, int Revision, int CiphertextLength,
    string CiphertextSha256, bool Changed);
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
    internal const int MaxRetainedAdmissions = 32;
    internal const long MaxGeneration = 2 + MaxRetainedAdmissions;
    internal const long MaxLength = (long)ChunkBytes * MaxChunks;
    internal const long MaxChangedCiphertextBytes = 16L * ChunkBytes + 16 * E2eeCrypto.ChunkOverhead + E2eeCrypto.SaltSize;

    internal static int RevisionForChange(long targetGeneration, bool existed)
        => targetGeneration == 3 ? (existed ? 1 : 0) : checked((int)(targetGeneration - 2));

    internal static int ChunkCount(long length) => checked((int)Math.Max(1L, (length + ChunkBytes - 1) / ChunkBytes));
    internal static int PlainLength(long length, int ordinal)
        => checked((int)Math.Min(ChunkBytes, Math.Max(0, length - (long)ordinal * ChunkBytes)));
    internal static int BodyLength(long length, int ordinal)
        => PlainLength(length, ordinal) + E2eeCrypto.ChunkOverhead + (ordinal == 0 ? E2eeCrypto.SaltSize : 0);

    internal static async Task<V8DeltaPreparedSave> PrepareAsync(V8AuthenticatedFileReadDescriptor baseline,
        Guid baselineSaveId, Guid saveId, long length, IReadOnlyCollection<int> changedOrdinals,
        Func<int, int, CancellationToken, ValueTask<byte[]>> readChangedPlaintext, byte[] groupKey,
        V8SlotSignerPin owner, ReadOnlyMemory<byte> communicationPassphrase, ReadOnlyMemory<byte> signingSalt,
        int signingVersion, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(baseline);
        ArgumentNullException.ThrowIfNull(changedOrdinals);
        ArgumentNullException.ThrowIfNull(readChangedPlaintext);
        if (baseline.Scope.ContentGeneration is < 2 or >= MaxGeneration || baselineSaveId == Guid.Empty || saveId == Guid.Empty
            || saveId == baselineSaveId || baseline.ChunkSize != ChunkBytes
            || baseline.PlaintextLength is < 0 or > MaxLength
            || length is < 0 or > MaxLength || baseline.Chunks.Count != ChunkCount(baseline.PlaintextLength)
            || baseline.Chunks.Where((r, i) => r.Ordinal != i || r.Revision < 0 || r.Revision > baseline.Scope.ContentGeneration - 2).Any())
            throw new ArgumentException("A bounded differential candidate requires an authenticated previous layout.");
        var changed = changedOrdinals.ToHashSet();
        int count = ChunkCount(length);
        if (changed.Count != changedOrdinals.Count || changed.Any(x => x < 0 || x >= count)
            || changed.Count > 16 || changed.Count == 0 && length == baseline.PlaintextLength)
            throw new InvalidDataException("A bounded nonempty logical differential is required.");
        long cost = changed.Sum(i => (long)BodyLength(length, i));
        if (cost > MaxChangedCiphertextBytes) throw new InvalidDataException("Changed ciphertext exceeds the private RAM bound.");
        for (int i = 0; i < count; i++)
            if (!changed.Contains(i) && (i >= baseline.Chunks.Count
                || PlainLength(length, i) != PlainLength(baseline.PlaintextLength, i)))
                throw new InvalidDataException("A new or boundary-resized ordinal requires explicit changed plaintext.");

        var target = new V8PinnedReadScope(baseline.Scope.File, checked(baseline.Scope.ContentGeneration + 1));
        byte[] salt = Convert.FromHexString(baseline.FileSaltHex);
        byte[] dek = V8FileDekRecords.Unwrap(baseline.FileDek, groupKey, target.File);
        var bodies = new Dictionary<int, byte[]>();
        bool transferred = false;
        try
        {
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
                try
                {
                    if (plain.Length != required) throw new InvalidDataException("Changed plaintext length mismatch.");
                    byte[] body = E2eeCrypto.EncryptChunk(plain, dek, ordinal, salt, ordinal == 0, revision,
                        algorithm: "chacha20-poly1305");
                    bodies.Add(ordinal, body);
                    chunks[ordinal] = new(ordinal, revision, body.Length, Convert.ToHexString(SHA256.HashData(body)), true);
                }
                finally { CryptographicOperations.ZeroMemory(plain); }
            }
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
            var proof = V8CommunicationIdentity.SignFileProof(communicationPassphrase.Span, signingSalt.Span,
                signingVersion, target.File.DeploymentId, owner, target, metadata);
            var intent = new V8DeltaIntent(target, saveId, baselineSaveId, length, ChunkBytes,
                baseline.FileDek with { EncodedEnvelope = baseline.FileDek.EncodedEnvelope.ToArray() }, metadata, proof,
                Array.AsReadOnly(chunks));
            var draft = new V8DeltaPreparedSave(intent, new System.Collections.ObjectModel.ReadOnlyDictionary<int, byte[]>(bodies));
            transferred = true;
            return draft;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
            CryptographicOperations.ZeroMemory(salt);
            if (!transferred) foreach (var body in bodies.Values) CryptographicOperations.ZeroMemory(body);
        }
    }
}
