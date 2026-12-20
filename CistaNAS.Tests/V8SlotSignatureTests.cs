using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V8;
using Org.BouncyCastle.Crypto.Parameters;

namespace CistaNAS.Tests;

public sealed class V8SlotSignatureTests
{
    private static readonly Guid Deployment = Guid.Parse("23dea30f-f456-48ee-8c03-ca10c410569d");
    private static readonly Guid Slot = Guid.Parse("7bddab91-3a8a-4e43-a909-1fff366467bd");
    private static readonly Guid Volume = Guid.Parse("2378614d-0e89-4b7d-a34b-23ab37e06bff");
    private static MLDsaPrivateKeyParameters NewKey() =>
        MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_65, RandomNumberGenerator.GetBytes(32));
    private static byte[] Public(MLDsaPrivateKeyParameters key) => key.GetPublicKey().GetEncoded();

    [Fact]
    public void FingerprintStaysTheSameAcrossInvitationsButNotDifferentSigningKeys()
    {
        byte[] key = Public(NewKey());
        Assert.Equal(64, V8SlotSignatures.GetFingerprint(key).Length);
        Assert.Equal(V8SlotSignatures.GetFingerprint(key), V8SlotSignatures.GetFingerprint((byte[])key.Clone()));
        Assert.NotEqual(V8SlotSignatures.GetFingerprint(key), V8SlotSignatures.GetFingerprint(Public(NewKey())));
    }

    [Fact]
    public void BothSignaturesAndThePinnedKeysAreRequired()
    {
        var recipient = NewKey();
        var owner = NewKey();
        byte[] rp = Public(recipient), op = Public(owner);
        var pin = new V8SlotSignerPin("recipient", V8SlotSignatures.GetFingerprint(rp));
        var allowedOwner = new V8SlotSignerPin("owner", V8SlotSignatures.GetFingerprint(op));
        var policy = new V8SlotPolicy(Deployment, Slot, pin.UserId, SHA256.HashData([7, 8]), new byte[32], 1, 3, 2, [allowedOwner]);
        var attachment = new V8SlotAttachment(Deployment, Slot, pin.UserId, allowedOwner.UserId, Volume, 2, V8SlotSignatures.GetPolicyDigest(policy), 9, [6, 2, 1]);
        byte[] ps = V8SlotSignatures.SignPolicy(policy, recipient);
        byte[] approval = V8SlotSignatures.SignAttachment(attachment, owner);

        bool Verify(V8SlotPolicy p, V8SlotAttachment a, byte[]? rs = null, byte[]? os = null,
            byte[]? suppliedOwner = null, int minimum = 2) =>
            V8SlotSignatures.VerifyAttachment(p, rs ?? ps, pin, rp, a, os ?? approval, suppliedOwner ?? op,
                [7, 8], Deployment, Slot, Volume, 9, minimum);

        Assert.True(Verify(policy, attachment));
        Assert.False(Verify(policy with { MaxVolumes = 4 }, attachment));
        Assert.False(Verify(policy with { DerivationSalt = new byte[31] }, attachment));
        Assert.False(Verify(policy with { SlotPublicKeySha256 = SHA256.HashData([9]) }, attachment));
        Assert.False(Verify(policy, attachment with { EncryptedKeyEnvelope = [4, 5] }));
        Assert.False(Verify(policy, attachment with { VolumeId = Guid.NewGuid() }));
        Assert.False(Verify(policy, attachment with { DeploymentId = Guid.NewGuid() }));
        Assert.False(Verify(policy, attachment with { KeyEpoch = 8 }));
        var changedPolicy = policy with { MaxVolumes = 4 };
        Assert.False(Verify(changedPolicy, attachment, rs: V8SlotSignatures.SignPolicy(changedPolicy, recipient)));
        Assert.False(V8SlotSignatures.MatchesSlotEncryptionKey(policy, [7, 9]));
        Assert.False(Verify(policy, attachment, suppliedOwner: Public(NewKey())));
        var untrusted = NewKey();
        Assert.False(Verify(policy, attachment, rs: V8SlotSignatures.SignPolicy(policy, untrusted)));
        Assert.False(Verify(policy, attachment, os: V8SlotSignatures.SignAttachment(attachment, untrusted)));
        Assert.False(Verify(policy, attachment, minimum: 3));
    }

    [Fact]
    public void UserSetPairIsBoundToBothValuesAndItsSlotPolicy()
    {
        var recipient = NewKey();
        byte[] publicKey = Public(recipient);
        var pin = new V8SlotSignerPin("recipient", V8SlotSignatures.GetFingerprint(publicKey));
        var member = new V8SlotSignerPin("allowed-owner", V8SlotSignatures.GetFingerprint(Public(NewKey())));
        var policy = new V8SlotPolicy(Deployment, Slot, pin.UserId, new byte[32], new byte[32], 1, 3, 1, [member]);
        var entry = V8SlotSignatures.SignUserSetEntry(policy, member, recipient);
        Assert.True(V8SlotSignatures.VerifyUserSetEntry(policy, entry, pin, publicKey));
        Assert.False(V8SlotSignatures.VerifyUserSetEntry(policy, entry with { UserId = "other-owner" }, pin, publicKey));
        Assert.False(V8SlotSignatures.VerifyUserSetEntry(policy, entry with { Fingerprint = new string('0', 64) }, pin, publicKey));
        Assert.False(V8SlotSignatures.VerifyUserSetEntry(policy with { SlotId = Guid.NewGuid() }, entry, pin, publicKey));
        Assert.False(V8SlotSignatures.VerifyUserSetEntry(policy with { Generation = 2 }, entry, pin, publicKey));
    }

    [Fact]
    public void CanonicalOwnerOrderDoesNotAffectVerificationAndDuplicateAccountsAreRejected()
    {
        var recipient = NewKey();
        byte[] publicKey = Public(recipient);
        var pin = new V8SlotSignerPin("recipient", V8SlotSignatures.GetFingerprint(publicKey));
        var first = new V8SlotSignerPin("first", V8SlotSignatures.GetFingerprint(Public(NewKey())));
        var second = new V8SlotSignerPin("second", V8SlotSignatures.GetFingerprint(Public(NewKey())));
        var policy = new V8SlotPolicy(Deployment, Slot, pin.UserId, new byte[32], new byte[32], 1, 3, 1, [second, first]);
        byte[] sig = V8SlotSignatures.SignPolicy(policy, recipient);

        Assert.True(V8SlotSignatures.VerifyPolicy(policy with { Owners = [first, second] }, sig, pin, publicKey, Deployment, Slot, 1));
        Assert.False(V8SlotSignatures.VerifyPolicy(policy with { Owners = [first] }, sig, pin, publicKey, Deployment, Slot, 1));
        Assert.Throws<ArgumentException>(() => V8SlotSignatures.SignPolicy(policy with { Owners = [first, first] }, recipient));
    }
}
