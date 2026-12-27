using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Shared.Crypto;

namespace CistaNAS.Tests;

public sealed class V8CommunicationIdentityTests
{
    private static readonly Guid Deployment = Guid.Parse("2c8ee28e-f3cf-4469-b7af-ed7da28c321a");

    [Fact]
    public void BrowserArgonSeedSignerAuthenticatesSharedNamespaceAndRejectsOtherPin()
    {
        byte[] password = "synthetic communication phrase"u8.ToArray();
        byte[] salt = V8CommunicationIdentity.CreateSalt();
        byte[] baseKey = Argon2idKdf.Derive(password, salt, timeCost: 4, memoryKiB: 65536, parallelism: 4, length: 32);
        byte[] group = RandomNumberGenerator.GetBytes(32);
        var publicKey = V8CommunicationIdentity.DerivePublicKey(password, salt, 1, Deployment, "owner");
        var card = V8ContactIdentity.CreateCard(Deployment, "owner", publicKey);
        var pin = new V8SlotSignerPin("owner", card.Fingerprint);
        try
        {
            using var signer = V8CommunicationIdentity.CreateScopedSignerFromArgonBase(baseKey, salt, 1, Deployment, pin);
            var volume = Guid.NewGuid(); var node = Guid.NewGuid();
            var directory = V8NamespaceRecords.SealWithSigner("browser", group,
                new(Deployment, volume, node, null, null, 1, 1, 0, node), pin, signer);
            Assert.Equal("browser", V8NamespaceRecords.Open(directory.Mutation, pin, card, directory, group));
            var unlink = V8NamespaceRecords.SealDirectoryUnlinkWithSigner(directory, Guid.NewGuid(), pin, signer);
            Assert.True(V8NamespaceRecords.VerifyDirectoryUnlink(unlink, pin, card));
            var fileId = Guid.NewGuid();
            var file = V8NamespaceRecords.SealWithSigner("file.txt", group,
                new(Deployment, volume, fileId, node, fileId, 1, 1, 1, Guid.NewGuid()), pin, signer);
            var remove = V8NamespaceRecords.SealFileUnlinkWithSigner(file, 1, Guid.NewGuid(), pin, signer);
            Assert.True(V8NamespaceRecords.VerifyFileUnlink(remove, pin, card));
            Assert.Throws<CryptographicException>(() => signer.SignStatement(Guid.NewGuid(), pin, [1]));
            Assert.Throws<CryptographicException>(() => signer.SignStatement(Deployment, new("other", pin.Fingerprint), [1]));
            signer.Dispose();
            Assert.False(signer.IsBoundTo(Deployment, pin));
            Assert.Throws<CryptographicException>(() => signer.SignStatement(Deployment, pin, [1]));
            baseKey[0] ^= 1;
            Assert.Throws<CryptographicException>(() =>
                V8CommunicationIdentity.CreateScopedSignerFromArgonBase(baseKey, salt, 1, Deployment, pin));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(password);
            CryptographicOperations.ZeroMemory(baseKey);
            CryptographicOperations.ZeroMemory(group);
        }
    }

    [Fact]
    public void BrowserArgonEnrollmentMatchesNativeIdentityAndVerifiesExactContext()
    {
        byte[] password = "synthetic portable enrollment"u8.ToArray();
        byte[] salt = V8CommunicationIdentity.CreateSalt();
        byte[] raw = Argon2idKdf.Derive(password, salt, timeCost: 4, memoryKiB: 65536, parallelism: 4, length: 32);
        try
        {
            var browser = V8CommunicationIdentity.CreateEnrollmentFromArgonBase(raw, salt, 1, Deployment, "owner");
            var native = V8CommunicationIdentity.CreateEnrollment(password, salt, 1, Deployment, "owner");
            Assert.Equal(native.Card.SigningPublicKey, browser.Card.SigningPublicKey);
            Assert.Equal(native.Card.Fingerprint, browser.Card.Fingerprint);
            Assert.True(V8IdentityEnrollmentProof.Verify(browser, Deployment, "owner"));
            Assert.False(V8IdentityEnrollmentProof.Verify(browser, Guid.NewGuid(), "owner"));
            Assert.False(V8IdentityEnrollmentProof.Verify(browser, Deployment, "other"));
        }
        finally { CryptographicOperations.ZeroMemory(password); CryptographicOperations.ZeroMemory(raw); }
    }

    [Fact]
    public void EnrolledIdentitySignsDifferentSlotsAndOwnerSignsAttachment()
    {
        byte[] recipientSalt = V8CommunicationIdentity.CreateSalt();
        byte[] ownerSalt = V8CommunicationIdentity.CreateSalt();
        var recipientPublic = V8CommunicationIdentity.DerivePublicKey("受け取り用 synthetic phrase"u8,
            recipientSalt, 1, Deployment, "recipient");
        var ownerPublic = V8CommunicationIdentity.DerivePublicKey("owner synthetic phrase"u8,
            ownerSalt, 1, Deployment, "owner");
        var recipient = new V8SlotSignerPin("recipient", V8SlotSignatures.GetFingerprint(recipientPublic));
        var owner = new V8SlotSignerPin("owner", V8SlotSignatures.GetFingerprint(ownerPublic));
        byte[] encryptionKey = [1, 2, 3];
        var policy = new V8SlotPolicy(Deployment, Guid.NewGuid(), recipient.UserId, SHA256.HashData(encryptionKey),
            new byte[32], 1, 2, 1, [owner]);
        var second = policy with { SlotId = Guid.NewGuid() };

        var firstSigned = V8CommunicationIdentity.SignPolicy("受け取り用 synthetic phrase"u8,
            recipientSalt, 1, Deployment, recipient, policy);
        var secondSigned = V8CommunicationIdentity.SignPolicy("受け取り用 synthetic phrase"u8,
            recipientSalt, 1, Deployment, recipient, second);
        Assert.True(V8SlotSignatures.VerifyPolicy(second, secondSigned.Signature, recipient, recipientPublic,
            Deployment, second.SlotId, 1));
        var entry = Assert.Single(firstSigned.UserSet);
        Assert.True(V8SlotSignatures.VerifyUserSetEntry(policy, entry, recipient, recipientPublic));
        Assert.False(V8SlotSignatures.VerifyUserSetEntry(second, entry, recipient, recipientPublic));

        var attachment = new V8SlotAttachment(Deployment, policy.SlotId, recipient.UserId, owner.UserId,
            Guid.NewGuid(), policy.Generation, V8SlotSignatures.GetPolicyDigest(policy), 2, [4, 5, 6]);
        byte[] signature = V8CommunicationIdentity.SignAttachment("owner synthetic phrase"u8, ownerSalt,
            1, Deployment, owner, attachment);
        Assert.True(V8SlotSignatures.VerifyAttachment(policy, firstSigned.Signature, recipient, recipientPublic,
            attachment, signature, ownerPublic, encryptionKey, Deployment, policy.SlotId, attachment.VolumeId, 2, 1));
        Assert.Throws<CryptographicException>(() => V8CommunicationIdentity.SignAttachment("wrong synthetic phrase"u8,
            ownerSalt, 1, Deployment, owner, attachment));
        Assert.Throws<ArgumentException>(() => V8CommunicationIdentity.SignAttachment("owner synthetic phrase"u8,
            ownerSalt, 1, Deployment, owner, attachment with { OwnerId = "different-owner" }));
    }

    [Fact]
    public void DerivationIsStableButScopedAndRejectsInvalidInputs()
    {
        var salt = Enumerable.Range(0, 32).Select(x => (byte)x).ToArray();
        string Key(byte[] s, Guid origin, string user) => V8SlotSignatures.GetFingerprint(
            V8CommunicationIdentity.DerivePublicKey("portable synthetic phrase"u8, s, 1, origin, user));
        string enrolled = Key(salt, Deployment, "owner");
        Assert.Equal(enrolled, Key(salt.ToArray(), Deployment, "owner"));
        Assert.NotEqual(enrolled, Key(salt, Deployment, "other"));
        Assert.NotEqual(enrolled, Key(salt, Guid.NewGuid(), "owner"));
        var otherSalt = salt.ToArray();
        otherSalt[0] ^= 1;
        Assert.NotEqual(enrolled, Key(otherSalt, Deployment, "owner"));
        Assert.Throws<CryptographicException>(() => V8CommunicationIdentity.DerivePublicKey(
            "test"u8, salt, 2, Deployment, "owner"));
        Assert.Throws<ArgumentException>(() => V8CommunicationIdentity.DerivePublicKey(
            "test"u8, new byte[31], 1, Deployment, "owner"));
        var malformed = Assert.Throws<ArgumentException>(() => V8CommunicationIdentity.DerivePublicKey(
            new byte[] { 0xFF }, salt, 1, Deployment, "owner"));
        Assert.Null(malformed.InnerException);
    }
}
