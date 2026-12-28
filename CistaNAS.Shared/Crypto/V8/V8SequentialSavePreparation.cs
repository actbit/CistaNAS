using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace CistaNAS.Shared.Crypto.V8;

// Draft contracts for a separately gated sequential save protocol. This is not a
// mapped API and does not relax or call the existing four-object writer.
internal sealed record V8SequentialReservation(V8PinnedReadScope Target, Guid SaveId, long Length, int PlainChunkBytes,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] V8AuthenticatedNamespaceRecord? InitialName = null)
{
    internal long PreviousGeneration => Target.ContentGeneration - 1;

    internal bool HasValidInitialNameShape => InitialName is null || (Target is { ContentGeneration: 1, File: { } file }
        && InitialName is { Mutation: { } m, Signature.Length: V8SlotSignatures.SignatureLength,
            EncryptedName.Length: >= V8NamespaceRecords.MinEncryptedNameLength and <= V8NamespaceRecords.MaxEncryptedNameLength, NameLookupToken.Length: 64 }
        && m.DeploymentId == file.DeploymentId && m.VolumeId == file.VolumeId && m.KeyEpoch == file.KeyEpoch
        && m.FileId == file.FileId && m.NodeId != Guid.Empty && m.ContentGeneration == 1 && m.NodeRevision == 1
        && m.OperationId == SaveId && !m.IsReplacement && m.PreviousNameSha256 is null);

    internal V8SequentialReservation FreezeInitialName() => InitialName is null ? this : this with
    {
        InitialName = InitialName with { EncryptedName = InitialName.EncryptedName.ToArray(), Signature = InitialName.Signature.ToArray() }
    };
}

internal sealed record V8SequentialObject(int Ordinal, int CiphertextLength, string CiphertextSha256);
internal sealed record V8SequentialStageReceipt(Guid SaveId, V8SequentialObject Object);
internal sealed record V8SequentialCommitIntent(V8SequentialReservation Reservation, V8FileDekRecord Dek,
    byte[] EncryptedMetadata, V8ConferredFileProof OwnerProof, IReadOnlyList<V8SequentialObject> Objects);
// The same original canonical intent digest, not a new receipt/signature format.
// A client supplies the digest of the exact object list it prepared, while the
// receiver reconstructs the list from durable immutable ordinal declarations.
internal sealed record V8SequentialCompactFinal(V8SequentialReservation Reservation, V8FileDekRecord Dek,
    byte[] EncryptedMetadata, V8ConferredFileProof OwnerProof, byte[] IntentSha256)
{
    internal static V8SequentialCompactFinal From(V8SequentialCommitIntent intent) =>
        new(intent.Reservation, intent.Dek, intent.EncryptedMetadata, intent.OwnerProof, V8SequentialIntentDigest.Compute(intent));
}

internal static class V8SequentialIntentDigest
{
    // Preserve SHA256(JsonSerializer.SerializeToUtf8Bytes(intent)) byte-for-byte
    // without retaining a second complete JSON manifest in memory.
    internal static byte[] Compute(V8SequentialCommitIntent intent)
    {
        using var sha = SHA256.Create();
        using var sink = new CryptoStream(Stream.Null, sha, CryptoStreamMode.Write, leaveOpen: true);
        JsonSerializer.Serialize(sink, intent);
        sink.FlushFinalBlock();
        return sha.Hash ?? throw new InvalidDataException("Missing sequential intent digest.");
    }
}

internal sealed record V8SequentialCommitReceipt(Guid SaveId, V8PinnedReadScope Published);

/// <summary>Use only for transport loss that leaves it unknown whether the peer
/// accepted the exact operation. It does not represent cancellation, conflict,
/// rejected authentication, or a failed content verification.</summary>
internal sealed class V8SequentialUnknownResultException : IOException { }

/// <summary>Transport must commit no bytes into the visible generation until the
/// complete manifest succeeds atomically. It consumes each borrowed ciphertext
/// before returning and never retains a reference to the borrowed RAM.</summary>
internal interface IV8SequentialSaveTransport
{
    Task BeginAsync(V8SequentialReservation reservation, CancellationToken cancellationToken);
    Task<V8SequentialStageReceipt> StageAsync(V8SequentialReservation reservation, V8SequentialObject descriptor,
        ReadOnlyMemory<byte> ciphertext, CancellationToken cancellationToken);
    Task<V8SequentialCommitReceipt> CommitAsync(V8SequentialCommitIntent commit, CancellationToken cancellationToken);
}

/// <summary>Explicit prototype for a single forward stream and one stable save
/// operation. No temporary client files, whole-file image, or changed legacy caps.
/// The existing AEAD, file DEK envelope and owner-signed layout remain in use.</summary>
internal static class V8SequentialSavePreparation
{
    internal const int PlainChunkLimit = 1024 * 1024;
    internal const int MaxPlainLength = 16 * PlainChunkLimit;
    internal const int MaxObjects = 16; // Existing private default, not protocol geometry.
    internal const int MaxSupportedObjects = V8PinnedFileReader.MaxManifestChunks;
    internal const long MaxSupportedPlainLength = (long)MaxSupportedObjects * PlainChunkLimit;
    internal const long MaxSupportedReservedBytes = MaxSupportedPlainLength
        + (long)MaxSupportedObjects * E2eeCrypto.ChunkOverhead + E2eeCrypto.SaltSize;

    internal static async Task<V8SequentialCommitReceipt> SaveAsync(
        V8SequentialReservation reservation, Stream plaintext, byte[] groupKey,
        V8SlotSignerPin owner, ReadOnlyMemory<byte> communicationPassphrase,
        ReadOnlyMemory<byte> signingSalt, int signingVersion,
        IV8SequentialSaveTransport transport, CancellationToken ct = default, long maxPlainLength = MaxPlainLength,
        Action<V8SequentialCommitIntent>? captureFinal = null, V8CommunicationIdentity.ScopedSigner? signer = null)
    {
        ArgumentNullException.ThrowIfNull(reservation);
        ArgumentNullException.ThrowIfNull(plaintext);
        ArgumentNullException.ThrowIfNull(transport);
        if (reservation.Target is not { ContentGeneration: > 0, File: { } scope }
            || reservation.SaveId == Guid.Empty || scope.DeploymentId == Guid.Empty
            || scope.VolumeId == Guid.Empty || scope.FileId == Guid.Empty || scope.KeyEpoch < 1
            || !reservation.HasValidInitialNameShape || reservation.InitialName is { } n && n.OwnerId != owner.UserId
            || reservation.PlainChunkBytes != PlainChunkLimit || maxPlainLength is <= 0 or > MaxSupportedPlainLength
            || reservation.Length < 0 || reservation.Length > maxPlainLength
            || !plaintext.CanRead || groupKey is not { Length: 32 }
            || (signer is null ? communicationPassphrase.Length is < 1 or > 4096 : !signer.IsBoundTo(scope.DeploymentId, owner)))
            throw new ArgumentException("One exact bounded named-free sequential V8 reservation is required.");
        reservation = reservation.FreezeInitialName();
        ct.ThrowIfCancellationRequested();
        await RetryOnceAsync(async () =>
        {
            await transport.BeginAsync(reservation, ct).ConfigureAwait(false);
            return true;
        }, ct).ConfigureAwait(false);

        byte[] dekBytes = E2eeCrypto.GenerateMasterKey();
        byte[] salt = E2eeCrypto.GenerateFileSalt();
        try
        {
            var dek = V8FileDekRecords.Wrap(dekBytes, groupKey, scope);
            int count = (int)Math.Max(1L, (reservation.Length + PlainChunkLimit - 1) / PlainChunkLimit);
            if (count > MaxSupportedObjects) throw new InvalidDataException("Too many sequential staged objects.");
            var objects = new V8SequentialObject[count];
            var metadata = new V8PinnedChunkMetadata[count];
            long left = reservation.Length;
            for (int ordinal = 0; ordinal < count; ordinal++)
            {
                ct.ThrowIfCancellationRequested();
                int length = (int)Math.Min(PlainChunkLimit, left);
                byte[] clear = new byte[length];
                byte[] cipher;
                try
                {
                    await plaintext.ReadExactlyAsync(clear.AsMemory(), ct).ConfigureAwait(false);
                    cipher = E2eeCrypto.EncryptChunk(clear, dekBytes, ordinal, salt, ordinal == 0,
                        algorithm: "chacha20-poly1305");
                }
                finally { CryptographicOperations.ZeroMemory(clear); }
                try
                {
                    string digest = Convert.ToHexString(SHA256.HashData(cipher));
                    var item = new V8SequentialObject(ordinal, cipher.Length, digest);
                    var response = await RetryOnceAsync(() => transport.StageAsync(reservation, item, cipher, ct), ct)
                        .ConfigureAwait(false);
                    if (response is not { } confirmed || confirmed.SaveId != reservation.SaveId || confirmed.Object != item)
                        throw new InvalidDataException("The peer did not confirm the exact staged ordinal.");
                    objects[ordinal] = item;
                    metadata[ordinal] = new(ordinal, 0, digest);
                }
                finally { CryptographicOperations.ZeroMemory(cipher); }
                left -= length;
            }
            byte[] terminal = new byte[1];
            try
            {
                if (await plaintext.ReadAsync(terminal.AsMemory(), ct).ConfigureAwait(false) != 0)
                    throw new InvalidDataException("The input exceeds its exact reserved length.");
            }
            finally { CryptographicOperations.ZeroMemory(terminal); }

            var layout = V8ReadManifestCommitment.Create(reservation.Target, reservation.Length,
                PlainChunkLimit, Convert.ToHexString(salt), metadata);
            byte[] encoded = JsonSerializer.SerializeToUtf8Bytes(layout);
            byte[] encryptedMetadata;
            try
            {
                encryptedMetadata = E2eeCrypto.EncryptChunk(encoded, dekBytes, int.MaxValue, [], false,
                    algorithm: "chacha20-poly1305");
            }
            finally { CryptographicOperations.ZeroMemory(encoded); }
            var proof = signer is null ? V8CommunicationIdentity.SignFileProof(communicationPassphrase.Span, signingSalt.Span,
                signingVersion, scope.DeploymentId, owner, reservation.Target, encryptedMetadata)
                : signer.SignFileProof(scope.DeploymentId, owner, reservation.Target, encryptedMetadata);
            var intent = new V8SequentialCommitIntent(reservation, dek, encryptedMetadata, proof,
                Array.AsReadOnly(objects));
            // The caller can retain only the exact final intent for a later
            // confirmation retry. Never re-encrypt a staged operation.
            captureFinal?.Invoke(intent);
            var result = await RetryOnceAsync(() => transport.CommitAsync(intent, ct), ct).ConfigureAwait(false);
            if (result is not { } exact || exact.SaveId != reservation.SaveId || exact.Published != reservation.Target)
                throw new InvalidDataException("The peer did not confirm the exact committed generation.");
            return exact;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dekBytes);
            CryptographicOperations.ZeroMemory(salt);
        }
    }

    private static async Task<T> RetryOnceAsync<T>(Func<Task<T>> operation, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        try { return await operation().ConfigureAwait(false); }
        catch (V8SequentialUnknownResultException) when (!ct.IsCancellationRequested)
        {
            ct.ThrowIfCancellationRequested();
            return await operation().ConfigureAwait(false);
        }
    }
}
