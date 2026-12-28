using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;
using CistaNAS.Shared.Crypto.V7;

namespace CistaNAS.Shared.Crypto.V8;

/// <summary>The exact namespace mutation, not a claim about the current file generation.
/// A later content-only save does not invalidate a previously committed name.</summary>
public sealed record V8NamespaceMutation(Guid DeploymentId, Guid VolumeId, Guid NodeId,
    Guid? ParentNodeId, Guid? FileId, int KeyEpoch, long NodeRevision,
    long ContentGeneration, Guid OperationId,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? PreviousNameSha256 = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool IsReplacement = false);

/// <summary>Opaque storage representation. A null FileId denotes a directory.</summary>
public sealed record V8AuthenticatedNamespaceRecord(V8NamespaceMutation Mutation, string OwnerId,
    string NameLookupToken, byte[] EncryptedName, byte[] Signature);

public sealed record V8RootFileUnlinkProof(V8AuthenticatedNamespaceRecord PreviousName,
    long ObservedContentGeneration, Guid OperationId, byte[] Signature,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Guid? ReplacementMoveOperationId = null);

/// <summary>Exact owner-authorized compound intent. The destination proof is
/// not permission to remove an arbitrary occupant of the target name. A store
/// must compare both live frames and generations and publish both or neither.</summary>
public sealed record V8FileReplaceProof(V8AuthenticatedNamespaceRecord Source,
    V8AuthenticatedNamespaceRecord Proposed, V8RootFileUnlinkProof Destination, byte[] Signature);

public sealed record V8DirectoryUnlinkProof(V8AuthenticatedNamespaceRecord PreviousName,
    Guid OperationId, byte[] Signature);

public static class V8NamespaceRecords
{
    private static readonly UTF8Encoding Utf8 = new(false, true);
    private static ReadOnlySpan<byte> Header => "C8N\x01"u8;
    private const int SaltBytes = 32, NonceBytes = 12, TagBytes = 16, MaxNameBytes = 255;
    private const int Overhead = 4 + SaltBytes + NonceBytes + TagBytes;
    // C8N v1 includes the four-byte header as well as salt, nonce and tag.
    internal const int MinEncryptedNameLength = Overhead + 1;
    internal const int MaxEncryptedNameLength = Overhead + MaxNameBytes;

    public static V8AuthenticatedNamespaceRecord Seal(string name, byte[] groupKey,
        V8NamespaceMutation mutation, V8SlotSignerPin enrolledOwner, ReadOnlySpan<byte> communicationPassphrase,
        ReadOnlySpan<byte> signingSalt, int signingVersion)
        => SealCore(name, groupKey, mutation, enrolledOwner, communicationPassphrase, signingSalt, signingVersion, null);

    internal static V8AuthenticatedNamespaceRecord SealWithSigner(string name, byte[] groupKey,
        V8NamespaceMutation mutation, V8SlotSignerPin enrolledOwner, V8CommunicationIdentity.ScopedSigner signer)
        => SealCore(name, groupKey, mutation, enrolledOwner, [], [], 0, signer ?? throw new ArgumentNullException(nameof(signer)));

    private static V8AuthenticatedNamespaceRecord SealCore(string name, byte[] groupKey,
        V8NamespaceMutation mutation, V8SlotSignerPin enrolledOwner, ReadOnlySpan<byte> communicationPassphrase,
        ReadOnlySpan<byte> signingSalt, int signingVersion, V8CommunicationIdentity.ScopedSigner? signer)
    {
        if (!Valid(mutation) || groupKey is not { Length: 32 })
            throw new ArgumentException("A complete V8 mutation and volume key are required.");
        ArgumentNullException.ThrowIfNull(enrolledOwner);
        ValidateName(name);
        string token = LookupToken(name, groupKey, mutation);
        byte[] aad = Statement("CistaNAS/v8/namespace-aead/v1", mutation, enrolledOwner.UserId, token);
        byte[] salt = RandomNumberGenerator.GetBytes(SaltBytes);
        byte[] nonce = RandomNumberGenerator.GetBytes(NonceBytes);
        byte[] key = new byte[32];
        byte[] clear = Utf8.GetBytes(name);
        byte[] encrypted;
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, groupKey, key, salt, aad);
            var (_, ciphertext, tag) = ChaCha20Poly1305.Encrypt(clear, key, nonce, aad);
            encrypted = [.. Header, .. salt, .. nonce, .. ciphertext, .. tag];
        }
        finally
        {
            CryptographicOperations.ZeroMemory(clear);
            CryptographicOperations.ZeroMemory(key);
        }
        var statement = SignatureMessage(mutation, enrolledOwner.UserId, token, encrypted);
        var signature = signer is null
            ? V8CommunicationIdentity.SignNamespaceRecord(communicationPassphrase, signingSalt, signingVersion, enrolledOwner, mutation.DeploymentId, statement)
            : signer.SignStatement(mutation.DeploymentId, enrolledOwner, statement);
        return new(mutation, enrolledOwner.UserId, token, encrypted, signature);
    }

    /// <summary>Verifies against an independently expected mutation and owner pin. Does not
    /// grant access or establish freshness. The caller must enforce authoritative CAS and authorization.</summary>
    public static bool Verify(V8NamespaceMutation expected, V8SlotSignerPin pinnedOwner,
        V8ContactIdentityCard? ownerCard, V8AuthenticatedNamespaceRecord? record)
        => VerifiedSnapshot(expected, pinnedOwner, ownerCard, record) is not null;

    public static string Open(V8NamespaceMutation expected, V8SlotSignerPin pinnedOwner,
        V8ContactIdentityCard? ownerCard, V8AuthenticatedNamespaceRecord? record, byte[] groupKey)
    {
        if (groupKey is not { Length: 32 }) throw new ArgumentException("A V8 volume key is required.", nameof(groupKey));
        byte[] encrypted = VerifiedSnapshot(expected, pinnedOwner, ownerCard, record)
            ?? throw new InvalidDataException("The V8 namespace record did not match its expected owner and mutation.");
        // Strings and the immutable mutation are stable across verification and decryption.
        string token = record!.NameLookupToken;
        var aad = Statement("CistaNAS/v8/namespace-aead/v1", expected, pinnedOwner.UserId, token);
        byte[] key = new byte[32];
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, groupKey, key,
                encrypted.AsSpan(Header.Length, SaltBytes), aad);
            byte[] clear = ChaCha20Poly1305.DecryptStrict(
                encrypted.AsSpan(Header.Length + SaltBytes + NonceBytes, encrypted.Length - Overhead).ToArray(),
                encrypted[^TagBytes..], encrypted.AsSpan(Header.Length + SaltBytes, NonceBytes).ToArray(), key, aad);
            try
            {
                string name = Utf8.GetString(clear);
                ValidateName(name);
                if (!string.Equals(token, LookupToken(name, groupKey, expected), StringComparison.Ordinal))
                    throw new InvalidDataException("The authenticated V8 name does not match its lookup token.");
                return name;
            }
            finally { CryptographicOperations.ZeroMemory(clear); }
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    private static byte[]? VerifiedSnapshot(V8NamespaceMutation expected, V8SlotSignerPin? pinnedOwner,
        V8ContactIdentityCard? card, V8AuthenticatedNamespaceRecord? record)
    {
        if (!Valid(expected) || pinnedOwner is null || record is null || record.Mutation != expected
            || !string.Equals(pinnedOwner.UserId, record.OwnerId, StringComparison.Ordinal)
            || record.NameLookupToken is not { Length: 64 } token
            || token.Any(c => !(c is >= '0' and <= '9' or >= 'A' and <= 'F'))
            || record.EncryptedName is not { Length: >= MinEncryptedNameLength and <= MaxEncryptedNameLength }
            || record.Signature?.Length != V8SlotSignatures.SignatureLength
            || card?.SigningPublicKey?.Length != V8SlotSignatures.PublicKeyLength)
            return null;
        var ownedCard = card with { SigningPublicKey = card.SigningPublicKey.ToArray() };
        byte[] encrypted = record.EncryptedName.ToArray();
        byte[] signature = record.Signature.ToArray();
        if (!encrypted.AsSpan().StartsWith(Header)
            || !V8ContactIdentity.TryConfirmPin(ownedCard, expected.DeploymentId,
                pinnedOwner.UserId, pinnedOwner.Fingerprint, out _)) return null;
        try
        {
            return V8SlotSignatures.Verify(SignatureMessage(expected, record.OwnerId, token, encrypted),
                signature, ownedCard.SigningPublicKey) ? encrypted : null;
        }
        catch (ArgumentException) { return null; }
    }

    public static V8RootFileUnlinkProof SealRootUnlink(V8AuthenticatedNamespaceRecord previous,
        long observedContentGeneration, Guid operationId, V8SlotSignerPin owner,
        ReadOnlySpan<byte> communicationPassphrase, ReadOnlySpan<byte> signingSalt, int signingVersion)
        => SealUnlink(previous, observedContentGeneration, operationId, owner, communicationPassphrase, signingSalt, signingVersion, general: false, replacementMove: null);

    public static V8RootFileUnlinkProof SealFileUnlink(V8AuthenticatedNamespaceRecord previous,
        long observedContentGeneration, Guid operationId, V8SlotSignerPin owner,
        ReadOnlySpan<byte> communicationPassphrase, ReadOnlySpan<byte> signingSalt, int signingVersion)
        => SealUnlink(previous, observedContentGeneration, operationId, owner, communicationPassphrase, signingSalt, signingVersion, general: true, replacementMove: null);

    /// <summary>A destination terminal proof that is unusable by the standalone unlink route.</summary>
    public static V8RootFileUnlinkProof SealFileReplacementUnlink(V8AuthenticatedNamespaceRecord previous,
        long observedContentGeneration, Guid operationId, Guid moveOperationId, V8SlotSignerPin owner,
        ReadOnlySpan<byte> communicationPassphrase, ReadOnlySpan<byte> signingSalt, int signingVersion)
        => SealUnlink(previous, observedContentGeneration, operationId, owner, communicationPassphrase,
            signingSalt, signingVersion, general: true, replacementMove: moveOperationId);

    internal static V8RootFileUnlinkProof SealFileUnlinkWithSigner(V8AuthenticatedNamespaceRecord previous,
        long observedContentGeneration, Guid operationId, V8SlotSignerPin owner, V8CommunicationIdentity.ScopedSigner signer)
        => SealUnlink(previous, observedContentGeneration, operationId, owner, [], [], 0,
            general: true, replacementMove: null, signer: signer ?? throw new ArgumentNullException(nameof(signer)));

    private static V8RootFileUnlinkProof SealUnlink(V8AuthenticatedNamespaceRecord previous,
        long observedContentGeneration, Guid operationId, V8SlotSignerPin owner,
        ReadOnlySpan<byte> communicationPassphrase, ReadOnlySpan<byte> signingSalt, int signingVersion, bool general, Guid? replacementMove,
        V8CommunicationIdentity.ScopedSigner? signer = null)
    {
        ArgumentNullException.ThrowIfNull(previous);
        ArgumentNullException.ThrowIfNull(owner);
        if (!ValidUnlink(previous, observedContentGeneration, operationId, general)
            || !ValidReplacementUnlink(previous, operationId, replacementMove, general)
            || !string.Equals(previous.OwnerId, owner.UserId, StringComparison.Ordinal))
            throw new ArgumentException("An exact current signed file and fresh unlink operation are required.");
        var snapshot = previous with
        {
            EncryptedName = previous.EncryptedName.ToArray(), Signature = previous.Signature.ToArray(),
        };
        var statement = UnlinkStatement(snapshot, observedContentGeneration, operationId, general, replacementMove);
        byte[] signature = signer is null
            ? V8CommunicationIdentity.SignNamespaceRecord(communicationPassphrase, signingSalt, signingVersion, owner, snapshot.Mutation.DeploymentId, statement)
            : signer.SignStatement(snapshot.Mutation.DeploymentId, owner, statement);
        return new(snapshot, observedContentGeneration, operationId, signature, replacementMove);
    }

    public static bool VerifyRootUnlink(V8RootFileUnlinkProof? proof, V8SlotSignerPin owner,
        V8ContactIdentityCard card) => VerifyUnlink(proof, owner, card, general: false, replacementMove: null);

    public static bool VerifyFileUnlink(V8RootFileUnlinkProof? proof, V8SlotSignerPin owner,
        V8ContactIdentityCard card) => VerifyUnlink(proof, owner, card, general: true, replacementMove: null);

    public static bool VerifyFileReplacementUnlink(V8RootFileUnlinkProof? proof, Guid moveOperationId,
        V8SlotSignerPin owner, V8ContactIdentityCard card)
        => VerifyUnlink(proof, owner, card, general: true, replacementMove: moveOperationId);

    private static bool VerifyUnlink(V8RootFileUnlinkProof? proof, V8SlotSignerPin owner,
        V8ContactIdentityCard card, bool general, Guid? replacementMove)
    {
        if (proof is not { PreviousName: { Mutation: { } m } prior, Signature.Length: V8SlotSignatures.SignatureLength }
            || !ValidUnlink(prior, proof.ObservedContentGeneration, proof.OperationId, general)
            || proof.ReplacementMoveOperationId != replacementMove
            || !ValidReplacementUnlink(prior, proof.OperationId, replacementMove, general)
            || card?.SigningPublicKey?.Length != V8SlotSignatures.PublicKeyLength)
            return false;
        var verifiedCard = card with { SigningPublicKey = card.SigningPublicKey.ToArray() };
        if (!V8ContactIdentity.TryConfirmPin(verifiedCard, m.DeploymentId, owner.UserId, owner.Fingerprint, out _))
            return false;
        var owned = prior with { EncryptedName = prior.EncryptedName.ToArray(), Signature = prior.Signature.ToArray() };
        return Verify(m, owner, verifiedCard, owned)
            && V8SlotSignatures.Verify(UnlinkStatement(owned, proof.ObservedContentGeneration, proof.OperationId, general, replacementMove),
                proof.Signature.ToArray(), verifiedCard.SigningPublicKey);
    }

    private static bool ValidUnlink(V8AuthenticatedNamespaceRecord? previous, long observed, Guid operation, bool general)
        => previous is { Mutation: { FileId: { } file } m,
            EncryptedName.Length: >= MinEncryptedNameLength and <= MaxEncryptedNameLength, Signature.Length: V8SlotSignatures.SignatureLength, NameLookupToken.Length: 64 }
            && (general || m.ParentNodeId is null && m.NodeRevision is 1 or 2)
            && Valid(m) && file != Guid.Empty && (m.NodeRevision != 1 || m.ContentGeneration == 1)
            && m.ContentGeneration >= 1 && observed >= m.ContentGeneration
            && operation != Guid.Empty && operation != m.OperationId;

    private static bool ValidReplacementUnlink(V8AuthenticatedNamespaceRecord previous, Guid operation,
        Guid? replacementMove, bool general) => replacementMove is null || general
            && replacementMove != Guid.Empty && replacementMove != operation && replacementMove != previous.Mutation.OperationId;

    private static byte[] UnlinkStatement(V8AuthenticatedNamespaceRecord previous, long observed, Guid operation,
        bool general, Guid? replacementMove)
    {
        V7ContextField[] fields = [
            V7ContextField.Bytes("previous", SignatureMessage(previous.Mutation, previous.OwnerId,
                previous.NameLookupToken, previous.EncryptedName)),
            V7ContextField.Bytes("previous-signature", previous.Signature),
            V7ContextField.String("generation", observed.ToString(CultureInfo.InvariantCulture)),
            V7ContextField.String("unlink-operation", operation.ToString("N"))];
        return replacementMove is { } move
            ? V7BinaryEncoding.EncodeDomain("CistaNAS/v8/file-replacement-unlink/v1", [.. fields,
                V7ContextField.String("move-operation", move.ToString("N"))])
            : V7BinaryEncoding.EncodeDomain(general ? "CistaNAS/v8/file-unlink/v2" : "CistaNAS/v8/root-file-unlink/v1", fields);
    }

    /// <summary>Signs the exact source transition and separately signed destination
    /// terminal operation together. No standalone move/unlink substitutes for this proof.</summary>
    public static V8FileReplaceProof SealFileReplace(V8AuthenticatedNamespaceRecord source,
        V8AuthenticatedNamespaceRecord proposed, V8RootFileUnlinkProof destination,
        V8SlotSignerPin owner, ReadOnlySpan<byte> communicationPassphrase, ReadOnlySpan<byte> signingSalt,
        int signingVersion)
    {
        ArgumentNullException.ThrowIfNull(owner);
        var proof = SnapshotFileReplace(new(source, proposed, destination, []));
        if (proof is null || proof.Source.OwnerId != owner.UserId)
            throw new ArgumentException("Distinct exact signed source and destination files are required.");
        return proof with { Signature = V8CommunicationIdentity.SignNamespaceRecord(communicationPassphrase,
            signingSalt, signingVersion, owner, proof.Source.Mutation.DeploymentId, ReplaceStatement(proof)) };
    }

    /// <summary>Returns a verified owned copy of the complete intent, not a freshness
    /// or authorization decision about the live catalog.</summary>
    public static V8FileReplaceProof? VerifyFileReplace(V8FileReplaceProof? supplied, V8SlotSignerPin owner,
        V8ContactIdentityCard? card)
    {
        if (supplied?.Signature is not { Length: V8SlotSignatures.SignatureLength }
            || card?.SigningPublicKey?.Length != V8SlotSignatures.PublicKeyLength || owner is null)
            return null;
        var proof = SnapshotFileReplace(supplied);
        if (proof is null || proof.Signature.Length != V8SlotSignatures.SignatureLength) return null;
        var verifiedCard = card with { SigningPublicKey = card.SigningPublicKey.ToArray() };
        if (!Verify(proof.Source.Mutation, owner, verifiedCard, proof.Source)
            || !Verify(proof.Proposed.Mutation, owner, verifiedCard, proof.Proposed)
            || !VerifyFileReplacementUnlink(proof.Destination, proof.Proposed.Mutation.OperationId, owner, verifiedCard)) return null;
        return V8SlotSignatures.Verify(ReplaceStatement(proof), proof.Signature, verifiedCard.SigningPublicKey)
            ? proof : null;
    }

    private static V8FileReplaceProof? SnapshotFileReplace(V8FileReplaceProof? proof)
    {
        static bool Frame(V8AuthenticatedNamespaceRecord? frame) => frame is { Mutation: { FileId: not null },
            NameLookupToken.Length: 64, EncryptedName.Length: >= MinEncryptedNameLength and <= MaxEncryptedNameLength,
            Signature.Length: V8SlotSignatures.SignatureLength } && Valid(frame.Mutation)
            && frame.NameLookupToken.All(c => c is >= '0' and <= '9' or >= 'A' and <= 'F');
        static V8AuthenticatedNamespaceRecord Copy(V8AuthenticatedNamespaceRecord frame) => frame with
        { EncryptedName = frame.EncryptedName.ToArray(), Signature = frame.Signature.ToArray() };
        if (proof is not { Source: { } source, Proposed: { } proposed, Destination: { PreviousName: { } destination } unlink,
                Signature.Length: 0 or V8SlotSignatures.SignatureLength }
            || !Frame(source) || !Frame(proposed) || !Frame(destination)
            || unlink.Signature is not { Length: V8SlotSignatures.SignatureLength }) return null;
        var frozen = proof with { Source = Copy(source), Proposed = Copy(proposed),
            Destination = unlink with { PreviousName = Copy(destination), Signature = unlink.Signature.ToArray() },
            Signature = proof.Signature.ToArray() };
        var before = frozen.Source.Mutation;
        var after = frozen.Proposed.Mutation;
        var removed = frozen.Destination.PreviousName.Mutation;
        return frozen.Source.OwnerId is { Length: > 0 and <= 256 } owner
            && frozen.Proposed.OwnerId == owner && frozen.Destination.PreviousName.OwnerId == owner
            && before.DeploymentId == after.DeploymentId && before.DeploymentId == removed.DeploymentId
            && before.VolumeId == after.VolumeId && before.VolumeId == removed.VolumeId
            && before.KeyEpoch == after.KeyEpoch && before.KeyEpoch == removed.KeyEpoch
            && before.FileId == after.FileId && before.FileId != removed.FileId
            && before.NodeId == after.NodeId && before.NodeId != removed.NodeId
            && before.NodeRevision < long.MaxValue && after.NodeRevision == before.NodeRevision + 1
            && after.ContentGeneration >= before.ContentGeneration
            && after.IsReplacement && after.PreviousNameSha256 == PreviousNameDigest(frozen.Source)
            && frozen.Destination.ReplacementMoveOperationId == after.OperationId
            && after.ParentNodeId == removed.ParentNodeId
            && frozen.Proposed.NameLookupToken == frozen.Destination.PreviousName.NameLookupToken
            && (before.ParentNodeId != after.ParentNodeId || frozen.Source.NameLookupToken != frozen.Proposed.NameLookupToken)
            && new[] { before.OperationId, after.OperationId, removed.OperationId, frozen.Destination.OperationId }.Distinct().Count() == 4
            && ValidUnlink(frozen.Destination.PreviousName, frozen.Destination.ObservedContentGeneration,
                frozen.Destination.OperationId, general: true)
            && ValidReplacementUnlink(frozen.Destination.PreviousName, frozen.Destination.OperationId,
                frozen.Destination.ReplacementMoveOperationId, general: true) ? frozen : null;
    }

    private static byte[] ReplaceStatement(V8FileReplaceProof proof)
        => V7BinaryEncoding.EncodeDomain("CistaNAS/v8/atomic-file-replace/v1",
            V7ContextField.String("source", PreviousNameDigest(proof.Source)),
            V7ContextField.String("target", PreviousNameDigest(proof.Proposed)),
            V7ContextField.Bytes("destination-unlink", UnlinkStatement(proof.Destination.PreviousName,
                proof.Destination.ObservedContentGeneration, proof.Destination.OperationId, general: true,
                proof.Destination.ReplacementMoveOperationId)),
            V7ContextField.Bytes("destination-signature", proof.Destination.Signature));

    public static V8DirectoryUnlinkProof SealDirectoryUnlink(V8AuthenticatedNamespaceRecord previous,
        Guid operationId, V8SlotSignerPin owner, ReadOnlySpan<byte> communicationPassphrase,
        ReadOnlySpan<byte> signingSalt, int signingVersion)
        => SealDirectoryUnlinkCore(previous, operationId, owner, communicationPassphrase, signingSalt, signingVersion, null);

    internal static V8DirectoryUnlinkProof SealDirectoryUnlinkWithSigner(V8AuthenticatedNamespaceRecord previous,
        Guid operationId, V8SlotSignerPin owner, V8CommunicationIdentity.ScopedSigner signer)
        => SealDirectoryUnlinkCore(previous, operationId, owner, [], [], 0, signer ?? throw new ArgumentNullException(nameof(signer)));

    private static V8DirectoryUnlinkProof SealDirectoryUnlinkCore(V8AuthenticatedNamespaceRecord previous,
        Guid operationId, V8SlotSignerPin owner, ReadOnlySpan<byte> communicationPassphrase,
        ReadOnlySpan<byte> signingSalt, int signingVersion, V8CommunicationIdentity.ScopedSigner? signer)
    {
        ArgumentNullException.ThrowIfNull(previous);
        ArgumentNullException.ThrowIfNull(owner);
        if (!ValidDirectoryUnlink(previous, operationId) || previous.OwnerId != owner.UserId)
            throw new ArgumentException("An exact signed directory and fresh terminal operation are required.");
        var snapshot = previous with { EncryptedName = previous.EncryptedName.ToArray(), Signature = previous.Signature.ToArray() };
        var statement = DirectoryUnlinkStatement(snapshot, operationId);
        var signature = signer is null
            ? V8CommunicationIdentity.SignNamespaceRecord(communicationPassphrase, signingSalt, signingVersion, owner, snapshot.Mutation.DeploymentId, statement)
            : signer.SignStatement(snapshot.Mutation.DeploymentId, owner, statement);
        return new(snapshot, operationId, signature);
    }

    public static bool VerifyDirectoryUnlink(V8DirectoryUnlinkProof? proof, V8SlotSignerPin owner, V8ContactIdentityCard card)
    {
        if (proof is not { PreviousName: { Mutation: { } m } previous, Signature.Length: V8SlotSignatures.SignatureLength }
            || !ValidDirectoryUnlink(previous, proof.OperationId)
            || card?.SigningPublicKey?.Length != V8SlotSignatures.PublicKeyLength)
            return false;
        var verifiedCard = card with { SigningPublicKey = card.SigningPublicKey.ToArray() };
        if (!V8ContactIdentity.TryConfirmPin(verifiedCard, m.DeploymentId, owner.UserId, owner.Fingerprint, out _)) return false;
        var owned = previous with { EncryptedName = previous.EncryptedName.ToArray(), Signature = previous.Signature.ToArray() };
        return Verify(m, owner, verifiedCard, owned) && V8SlotSignatures.Verify(DirectoryUnlinkStatement(owned, proof.OperationId),
            proof.Signature.ToArray(), verifiedCard.SigningPublicKey);
    }

    private static bool ValidDirectoryUnlink(V8AuthenticatedNamespaceRecord? previous, Guid operation)
        => previous is { Mutation: { FileId: null, ContentGeneration: 0 } m, Signature.Length: V8SlotSignatures.SignatureLength,
            EncryptedName.Length: >= MinEncryptedNameLength and <= MaxEncryptedNameLength, NameLookupToken.Length: 64 }
            && Valid(m) && m.NodeRevision < long.MaxValue && operation != Guid.Empty && operation != m.OperationId;

    private static byte[] DirectoryUnlinkStatement(V8AuthenticatedNamespaceRecord previous, Guid operation)
        => V7BinaryEncoding.EncodeDomain("CistaNAS/v8/directory-unlink/v1",
            V7ContextField.Bytes("previous", SignatureMessage(previous.Mutation, previous.OwnerId,
                previous.NameLookupToken, previous.EncryptedName)),
            V7ContextField.Bytes("previous-signature", previous.Signature),
            V7ContextField.String("terminal-revision", (previous.Mutation.NodeRevision + 1).ToString(CultureInfo.InvariantCulture)),
            V7ContextField.String("operation", operation.ToString("N")));

    // Full 256-bit link to the exact previous signed opaque frame.
    // The legacy unlinked statement and its serialized shape are unchanged.
    public static string PreviousNameDigest(V8AuthenticatedNamespaceRecord prior)
        => Convert.ToHexString(SHA256.HashData(V7BinaryEncoding.EncodeDomain("CistaNAS/v8/namespace-predecessor/v1",
            V7ContextField.Bytes("statement", SignatureMessage(prior.Mutation, prior.OwnerId,
                prior.NameLookupToken, prior.EncryptedName)),
            V7ContextField.Bytes("signature", prior.Signature))));

    private static byte[] SignatureMessage(V8NamespaceMutation m, string owner, string token, byte[] encrypted)
        => V7BinaryEncoding.EncodeDomain("CistaNAS/v8/namespace-signature/v1",
            V7ContextField.Bytes("binding", Statement("CistaNAS/v8/namespace-statement/v1", m, owner, token)),
            V7ContextField.Bytes("ciphertext", encrypted));

    private static byte[] Statement(string domain, V8NamespaceMutation m, string owner, string token)
    {
        V7ContextField[] fields = [
            V7ContextField.String("owner", owner),
            V7ContextField.String("deployment", m.DeploymentId.ToString("N")),
            V7ContextField.String("volume", m.VolumeId.ToString("N")),
            V7ContextField.String("node", m.NodeId.ToString("N")),
            V7ContextField.String("parent", m.ParentNodeId?.ToString("N") ?? ""),
            V7ContextField.String("file", m.FileId?.ToString("N") ?? ""),
            V7ContextField.Int32("epoch", m.KeyEpoch),
            V7ContextField.String("revision", m.NodeRevision.ToString(CultureInfo.InvariantCulture)),
            V7ContextField.String("generation", m.ContentGeneration.ToString(CultureInfo.InvariantCulture)),
            V7ContextField.String("operation", m.OperationId.ToString("N")),
            V7ContextField.String("lookup", token)];
        return m.PreviousNameSha256 is null
            ? V7BinaryEncoding.EncodeDomain(domain, fields)
            : V7BinaryEncoding.EncodeDomain(domain + (m.IsReplacement ? "/replacement" : "/linked"), [.. fields,
                V7ContextField.String("previous-sha256", m.PreviousNameSha256)]);
    }

    private static string LookupToken(string name, byte[] groupKey, V8NamespaceMutation m)
    {
        byte[] info = V7BinaryEncoding.EncodeDomain("CistaNAS/v8/namespace-lookup/v1",
            V7ContextField.String("deployment", m.DeploymentId.ToString("N")),
            V7ContextField.String("volume", m.VolumeId.ToString("N")),
            V7ContextField.String("parent", m.ParentNodeId?.ToString("N") ?? ""),
            V7ContextField.Int32("epoch", m.KeyEpoch));
        byte[] key = new byte[32];
        byte[] folded = Utf8.GetBytes(name.ToUpperInvariant().Normalize(NormalizationForm.FormC));
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, groupKey, key, ReadOnlySpan<byte>.Empty, info);
            return Convert.ToHexString(HMACSHA256.HashData(key, folded));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(folded);
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static bool Valid(V8NamespaceMutation? m) => m is { KeyEpoch: > 0, NodeRevision: > 0 }
        && m.DeploymentId != Guid.Empty && m.VolumeId != Guid.Empty && m.NodeId != Guid.Empty
        && m.OperationId != Guid.Empty && m.ParentNodeId != Guid.Empty && m.ParentNodeId != m.NodeId
        && m.FileId != Guid.Empty && (m.FileId is null ? m.ContentGeneration == 0 : m.ContentGeneration > 0)
        && (!m.IsReplacement || m.FileId is not null && m.PreviousNameSha256 is not null)
        && (m.PreviousNameSha256 is null || m.NodeRevision >= 2
            && m.PreviousNameSha256 is { Length: 64 } digest
            && digest.All(c => c is >= '0' and <= '9' or >= 'A' and <= 'F'));

    private static void ValidateName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Length > MaxNameBytes || name is "." or ".."
            || !name.IsNormalized(NormalizationForm.FormC) || Utf8.GetByteCount(name) > MaxNameBytes
            || name[^1] is '.' or ' ' || name.Any(char.IsControl)
            || name.IndexOfAny(['/', '\\', ':', '<', '>', '|', '"', '?', '*']) >= 0)
            throw new ArgumentException("The V8 name must be one portable canonical component.", nameof(name));
        string stem = name.Split('.')[0].TrimEnd().ToUpperInvariant();
        if (stem is "CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$"
            || (stem.Length == 4 && (stem.StartsWith("COM", StringComparison.Ordinal)
                || stem.StartsWith("LPT", StringComparison.Ordinal))
                && (char.IsDigit(stem[3]) || stem[3] is '¹' or '²' or '³')))
            throw new ArgumentException("The V8 name is reserved on a portable client.", nameof(name));
    }
}

public static partial class V8CommunicationIdentity
{
    internal static byte[] SignNamespaceRecord(ReadOnlySpan<byte> passphrase, ReadOnlySpan<byte> salt,
        int version, V8SlotSignerPin enrolledOwner, Guid deployment, byte[] message)
    {
        var key = DerivePrivateKey(passphrase, salt, version, deployment, enrolledOwner.UserId);
        RequireEnrolledKey(key, enrolledOwner);
        return V8SlotSignatures.Sign(message, key);
    }
}
