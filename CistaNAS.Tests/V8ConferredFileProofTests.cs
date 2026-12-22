using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Tests;

public sealed class V8ConferredFileProofTests
{
    [Fact]
    public void FileProofMatchesOnlyPinnedOwnerAndExactFileGeneration()
    {
        var deployment = Guid.NewGuid();
        var scope = new V8PinnedReadScope(new(deployment, Guid.NewGuid(), Guid.NewGuid(), 1), 2);
        var salt = V8CommunicationIdentity.CreateSalt();
        byte[] metadata = [2, 4, 9, 8];
        var signingKey = V8CommunicationIdentity.DerivePublicKey("owner synthetic proof phrase"u8, salt,
            1, deployment, "owner");
        var ownerCard = V8ContactIdentity.CreateCard(deployment, "owner", signingKey);
        var owner = new V8SlotSignerPin("owner", ownerCard.Fingerprint);
        var proof = V8CommunicationIdentity.SignFileProof("owner synthetic proof phrase"u8, salt, 1,
            deployment, owner, scope, metadata);
        byte[] verified = Assert.IsType<byte[]>(V8ConferredFileVerification.VerifyMetadata(scope, owner, ownerCard, proof, metadata));
        Assert.Equal(metadata, verified);
        Assert.NotSame(metadata, verified);
        Assert.Null(V8ConferredFileVerification.VerifyMetadata(scope with { ContentGeneration = 3 }, owner, ownerCard, proof, metadata));
        var moved = scope with { File = scope.File with { VolumeId = Guid.NewGuid() } };
        Assert.Null(V8ConferredFileVerification.VerifyMetadata(moved, owner, ownerCard, proof with { Scope = moved }, metadata));
        var otherFile = scope with { File = scope.File with { FileId = Guid.NewGuid() } };
        Assert.Null(V8ConferredFileVerification.VerifyMetadata(otherFile, owner, ownerCard, proof with { Scope = otherFile }, metadata));
        var nextEpoch = scope with { File = scope.File with { KeyEpoch = 2 } };
        Assert.Null(V8ConferredFileVerification.VerifyMetadata(nextEpoch, owner, ownerCard, proof with { Scope = nextEpoch }, metadata));
        Assert.Null(V8ConferredFileVerification.VerifyMetadata(scope, owner with { Fingerprint = new string('0', 64) },
            ownerCard, proof, metadata));
        Assert.Null(V8ConferredFileVerification.VerifyMetadata(scope, owner, ownerCard, proof with { OwnerId = "other" }, metadata));
        byte[] badSignature = proof.Signature.ToArray();
        badSignature[0] ^= 1;
        Assert.Null(V8ConferredFileVerification.VerifyMetadata(scope, owner, ownerCard, proof with { Signature = badSignature }, metadata));
        metadata[0] ^= 1;
        Assert.Null(V8ConferredFileVerification.VerifyMetadata(scope, owner, ownerCard, proof, metadata));
        Assert.Equal((byte)2, verified[0]);
        Assert.Throws<CryptographicException>(() => V8CommunicationIdentity.SignFileProof("wrong synthetic phrase"u8,
            salt, 1, deployment, owner, scope, metadata));
        Assert.Throws<ArgumentException>(() => V8CommunicationIdentity.SignFileProof("owner synthetic proof phrase"u8,
            salt, 1, Guid.NewGuid(), owner, scope, metadata));
    }
}
