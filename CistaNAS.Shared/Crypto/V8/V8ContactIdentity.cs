using System.Text;

namespace CistaNAS.Shared.Crypto.V8;

/// <summary>Public contact details. A received card is a key lookup result, not a trust decision.</summary>
public sealed record V8ContactIdentityCard(Guid DeploymentId, string UserId, byte[] SigningPublicKey, string Fingerprint);

public static class V8ContactIdentity
{
    private const int MaxUserIdBytes = 256;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    public static V8ContactIdentityCard CreateCard(Guid deploymentId, string userId, ReadOnlySpan<byte> signingPublicKey)
    {
        if (deploymentId == Guid.Empty) throw new ArgumentException("A deployment ID is required.", nameof(deploymentId));
        if (!IsUserId(userId)) throw new ArgumentException("Invalid V8 contact user ID.", nameof(userId));
        if (signingPublicKey.Length != V8SlotSignatures.PublicKeyLength)
            throw new ArgumentException("Invalid V8 signing public key length.", nameof(signingPublicKey));
        var publicKey = signingPublicKey.ToArray();
        return new(deploymentId, userId, publicKey, V8SlotSignatures.GetFingerprint(publicKey));
    }

    /// <summary>Creates a pin only when the local deployment and independently verified stable
    /// identity match. Never populate the independent arguments from the card or its server response.</summary>
    public static bool TryConfirmPin(V8ContactIdentityCard? card, Guid expectedDeploymentId,
        string? independentlyVerifiedUserId, string? independentlyVerifiedFingerprint, out V8SlotSignerPin? pin)
    {
        pin = null;
        if (!IsValidFor(card, expectedDeploymentId, independentlyVerifiedUserId)
            || !IsFingerprint(independentlyVerifiedFingerprint)
            || !string.Equals(card!.Fingerprint, independentlyVerifiedFingerprint, StringComparison.OrdinalIgnoreCase))
            return false;

        pin = new(card.UserId, card.Fingerprint.ToUpperInvariant());
        return true;
    }

    internal static bool IsValidFor(V8ContactIdentityCard? card, Guid expectedDeploymentId, string? expectedUserId)
        => card is not null && expectedDeploymentId != Guid.Empty && card.DeploymentId == expectedDeploymentId
            && IsUserId(card.UserId) && string.Equals(card.UserId, expectedUserId, StringComparison.Ordinal)
            && card.SigningPublicKey?.Length == V8SlotSignatures.PublicKeyLength && IsFingerprint(card.Fingerprint)
            && string.Equals(V8SlotSignatures.GetFingerprint(card.SigningPublicKey), card.Fingerprint, StringComparison.OrdinalIgnoreCase);

    internal static bool IsUserId(string? userId)
    {
        if (userId is null || userId.Length is < 1 or > MaxUserIdBytes || string.IsNullOrWhiteSpace(userId))
            return false;
        try { return StrictUtf8.GetByteCount(userId) <= MaxUserIdBytes; }
        catch (EncoderFallbackException) { return false; }
    }

    private static bool IsFingerprint(string? fingerprint)
        => fingerprint is { Length: 64 } && fingerprint.All(Uri.IsHexDigit);
}
