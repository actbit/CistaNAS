using CistaNAS.Shared.Crypto.V7;

namespace CistaNAS.Shared.Crypto.V8;

/// <summary>Public, signed metadata for immutable first enrollment. The salt is public; private
/// key, passphrase and derivation seed are not part of this record.</summary>
public sealed record V8IdentityEnrollment(V8ContactIdentityCard Card, int DerivationVersion, byte[] Salt, byte[] Signature);

public static class V8IdentityEnrollmentProof
{
    /// <summary>Checks the proof against the deployment and stable user ID provided by an already
    /// authenticated session. This proof is replayable and is not login, a trusted contact pin,
    /// key replacement authorization, or evidence of fresh key possession.</summary>
    public static bool Verify(V8IdentityEnrollment? enrollment, Guid expectedDeploymentId, string? authenticatedUserId)
    {
        if (enrollment is not { Card: not null }
            || enrollment.DerivationVersion != V8CommunicationIdentity.DerivationVersion
            || enrollment.Salt?.Length != V8CommunicationIdentity.SaltSize
            || enrollment.Signature?.Length != V8SlotSignatures.SignatureLength
            || enrollment.Card.SigningPublicKey?.Length != V8SlotSignatures.PublicKeyLength)
            return false;

        var card = enrollment.Card with { SigningPublicKey = enrollment.Card.SigningPublicKey.ToArray() };
        if (!V8ContactIdentity.IsValidFor(card, expectedDeploymentId, authenticatedUserId))
            return false;

        return V8SlotSignatures.Verify(Encode(card, enrollment.DerivationVersion, enrollment.Salt),
            enrollment.Signature, card.SigningPublicKey);
    }

    internal static byte[] Encode(V8ContactIdentityCard card, int version, byte[] salt)
        => V7BinaryEncoding.EncodeDomain("CistaNAS/v8/first-signing-identity-enrollment",
            V7ContextField.String("algorithm", V8SlotSignatures.Algorithm),
            V7ContextField.String("deploymentId", card.DeploymentId.ToString("N")),
            V7ContextField.String("userId", card.UserId),
            V7ContextField.Int32("derivationVersion", version),
            V7ContextField.Bytes("salt", salt),
            V7ContextField.Bytes("signingPublicKey", card.SigningPublicKey));
}
