using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V8;
using Org.BouncyCastle.Crypto.Parameters;

namespace CistaNAS.Tests;

public sealed class V8ContactIdentityTests
{
    private static readonly Guid Deployment = Guid.Parse("2c8ee28e-f3cf-4469-b7af-ed7da28c321a");
    private static readonly Guid OtherDeployment = Guid.Parse("af8c0cf1-796a-4b40-8b4f-eb1b031eaf16");

    [Fact]
    public void ContactCardRequiresExpectedDeploymentAndIndependentFullIdentity()
    {
        byte[] first = PublicKey();
        var card = V8ContactIdentity.CreateCard(Deployment, "verified-account", first);
        var believedFingerprint = V8SlotSignatures.GetFingerprint(first).ToLowerInvariant();
        first[0] ^= 1;

        Assert.True(V8ContactIdentity.TryConfirmPin(card, Deployment, "verified-account", believedFingerprint, out var pin));
        Assert.Equal(new V8SlotSignerPin("verified-account", believedFingerprint.ToUpperInvariant()), pin);
        Assert.False(V8ContactIdentity.TryConfirmPin(card, Deployment, "another-account", believedFingerprint, out _));
        Assert.False(V8ContactIdentity.TryConfirmPin(card, OtherDeployment, card.UserId, believedFingerprint, out _));
        Assert.False(V8ContactIdentity.TryConfirmPin(card, Deployment, card.UserId, believedFingerprint[..16], out _));
        Assert.False(V8ContactIdentity.TryConfirmPin(card, Deployment, card.UserId, null, out _));
        Assert.False(V8ContactIdentity.TryConfirmPin(card with { SigningPublicKey = first }, Deployment, card.UserId, believedFingerprint, out _));
        var different = V8ContactIdentity.CreateCard(Deployment, card.UserId, PublicKey());
        Assert.False(V8ContactIdentity.TryConfirmPin(different, Deployment, card.UserId, believedFingerprint, out _));
    }

    [Fact]
    public void EnrollmentSignsOnlyInitialPublicMetadataForTheAuthenticatedAccount()
    {
        byte[] salt = V8CommunicationIdentity.CreateSalt();
        var enrollment = V8CommunicationIdentity.CreateEnrollment("synthetic portable phrase"u8,
            salt, V8CommunicationIdentity.DerivationVersion, Deployment, "account-日本語");
        string user = enrollment.Card.UserId;
        Assert.Equal(V8CommunicationIdentity.DerivePublicKey("synthetic portable phrase"u8,
            salt, V8CommunicationIdentity.DerivationVersion, Deployment, user), enrollment.Card.SigningPublicKey);
        // Replaying identical public proof is valid for idempotent first registration only.
        Assert.True(V8IdentityEnrollmentProof.Verify(enrollment, Deployment, user));
        Assert.True(V8IdentityEnrollmentProof.Verify(enrollment, Deployment, user));
        Assert.False(V8IdentityEnrollmentProof.Verify(enrollment, OtherDeployment, user));
        Assert.False(V8IdentityEnrollmentProof.Verify(enrollment, Deployment, "other-user"));
        Assert.False(V8IdentityEnrollmentProof.Verify(enrollment with { Card = enrollment.Card with { UserId = "other-user" } },
            Deployment, "other-user"));
        Assert.False(V8IdentityEnrollmentProof.Verify(enrollment with { Card = enrollment.Card with { DeploymentId = OtherDeployment } },
            OtherDeployment, user));
        Assert.False(V8IdentityEnrollmentProof.Verify(enrollment with { DerivationVersion = 2 }, Deployment, user));

        // A mutated caller salt does not alter returned enrollment; editing the enrollment salt invalidates its proof.
        salt[0] ^= 1;
        Assert.True(V8IdentityEnrollmentProof.Verify(enrollment, Deployment, user));
        Assert.False(V8IdentityEnrollmentProof.Verify(enrollment with { Salt = salt }, Deployment, user));
        Assert.False(V8IdentityEnrollmentProof.Verify(enrollment with { Salt = new byte[31] }, Deployment, user));

        var otherKey = V8ContactIdentity.CreateCard(Deployment, user, PublicKey());
        Assert.False(V8IdentityEnrollmentProof.Verify(enrollment with { Card = otherKey }, Deployment, user));
        Assert.False(V8IdentityEnrollmentProof.Verify(enrollment with { Card = enrollment.Card with { Fingerprint = otherKey.Fingerprint } },
            Deployment, user));
        Assert.False(V8IdentityEnrollmentProof.Verify(enrollment with { Signature = new byte[3] }, Deployment, user));
        var changedSignature = enrollment.Signature.ToArray();
        changedSignature[0] ^= 1;
        Assert.False(V8IdentityEnrollmentProof.Verify(enrollment with { Signature = changedSignature }, Deployment, user));
        Assert.False(V8IdentityEnrollmentProof.Verify(enrollment with { Card = enrollment.Card with { SigningPublicKey = null! } }, Deployment, user));
        Assert.False(V8IdentityEnrollmentProof.Verify(enrollment with { Card = null! }, Deployment, user));
        Assert.False(V8IdentityEnrollmentProof.Verify(null, Deployment, user));
    }

    [Fact]
    public void MalformedContactFieldsAreNotAccepted()
    {
        byte[] key = PublicKey();
        Assert.Throws<ArgumentException>(() => V8ContactIdentity.CreateCard(Guid.Empty, "user", key));
        Assert.Throws<ArgumentException>(() => V8ContactIdentity.CreateCard(Deployment, " ", key));
        Assert.Throws<ArgumentException>(() => V8ContactIdentity.CreateCard(Deployment, "\uD800", key));
        Assert.Throws<ArgumentException>(() => V8ContactIdentity.CreateCard(Deployment, new string('日', 86), key));
        Assert.Throws<ArgumentException>(() => V8ContactIdentity.CreateCard(Deployment, "user", new byte[1951]));
    }

    private static byte[] PublicKey()
        => MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_65, RandomNumberGenerator.GetBytes(32)).GetPublicKeyEncoded();
}
