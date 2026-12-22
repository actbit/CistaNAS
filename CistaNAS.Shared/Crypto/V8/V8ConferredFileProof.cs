using System.Globalization;
using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V7;

namespace CistaNAS.Shared.Crypto.V8;

/// <summary>A detached owner statement about one exact V8 file generation, not access
/// authorization. The signature does not establish that a generation is the latest.</summary>
public sealed record V8ConferredFileProof(V8PinnedReadScope Scope, string OwnerId,
    byte[] EncryptedMetadataSha256, byte[] Signature);

public static class V8ConferredFileVerification
{
    public const int MaxEncryptedMetadataBytes = 4096;

    /// <summary>Return an owned copy only when the independently expected scope, pinned
    /// owner's signature and encrypted metadata match. A server-supplied card or descriptor
    /// must never be used as the source of the expected scope or independent owner pin.</summary>
    public static byte[]? VerifyMetadata(V8PinnedReadScope expected, V8SlotSignerPin pinnedOwner,
        V8ContactIdentityCard? ownerCard, V8ConferredFileProof? proof, ReadOnlySpan<byte> encryptedMetadata)
    {
        if (!ValidScope(expected) || pinnedOwner is null || proof is null || proof.Scope != expected
            || !string.Equals(proof.OwnerId, pinnedOwner.UserId, StringComparison.Ordinal)
            || proof.EncryptedMetadataSha256?.Length != 32
            || proof.Signature?.Length != V8SlotSignatures.SignatureLength
            || ownerCard?.SigningPublicKey?.Length != V8SlotSignatures.PublicKeyLength
            || encryptedMetadata.Length is < 1 or > MaxEncryptedMetadataBytes)
            return null;

        // Verify and return the same snapshots even if caller-owned buffers are later reused.
        var card = ownerCard with { SigningPublicKey = ownerCard.SigningPublicKey.ToArray() };
        byte[] digest = proof.EncryptedMetadataSha256.ToArray();
        byte[] signature = proof.Signature.ToArray();
        byte[] owned = encryptedMetadata.ToArray();
        if (!V8ContactIdentity.TryConfirmPin(card, expected.File.DeploymentId,
                pinnedOwner.UserId, pinnedOwner.Fingerprint, out _)
            || !CryptographicOperations.FixedTimeEquals(digest, SHA256.HashData(owned)))
            return null;
        try
        {
            return V8SlotSignatures.Verify(SigningMessage(expected, pinnedOwner.UserId, digest),
                signature, card.SigningPublicKey) ? owned : null;
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    internal static bool ValidScope(V8PinnedReadScope? scope)
        => scope is { ContentGeneration: > 0, File: { KeyEpoch: > 0 } file }
            && file.DeploymentId != Guid.Empty && file.VolumeId != Guid.Empty && file.FileId != Guid.Empty;

    internal static byte[] SigningMessage(V8PinnedReadScope scope, string ownerId, byte[] metadataSha256)
    {
        if (!ValidScope(scope) || !V8ContactIdentity.IsUserId(ownerId) || metadataSha256.Length != 32)
            throw new ArgumentException("A complete V8 owner file statement is required.");
        return V7BinaryEncoding.EncodeDomain("CistaNAS/v8/owner-file-proof/v1",
            V7ContextField.String("owner", ownerId),
            V7ContextField.String("deployment", scope.File.DeploymentId.ToString("N")),
            V7ContextField.String("volume", scope.File.VolumeId.ToString("N")),
            V7ContextField.String("file", scope.File.FileId.ToString("N")),
            V7ContextField.Int32("epoch", scope.File.KeyEpoch),
            V7ContextField.String("generation", scope.ContentGeneration.ToString(CultureInfo.InvariantCulture)),
            V7ContextField.Bytes("encryptedMetadataSha256", metadataSha256));
    }
}
