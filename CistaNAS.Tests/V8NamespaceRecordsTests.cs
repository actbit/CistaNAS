using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;

namespace CistaNAS.Tests;

public sealed class V8NamespaceRecordsTests
{
    [Fact]
    public void Full255ByteNameUses64ByteFrameAndRemainsValidForReservationAndUnlink()
    {
        var (scope, key, salt, card, pin) = Fixture();
        string name = new string('a', 255);
        var record = V8NamespaceRecords.Seal(name, key, scope, pin, "synthetic test password"u8, salt, 1);
        Assert.Equal(319, record.EncryptedName.Length);
        Assert.Equal(name, V8NamespaceRecords.Open(scope, pin, card, record, key));
        VerifyPacked(record, 347);
        var linkedScope = scope with { NodeRevision = 2, OperationId = Guid.NewGuid(),
            PreviousNameSha256 = V8NamespaceRecords.PreviousNameDigest(record) };
        var renamed = V8NamespaceRecords.Seal(new string('b', 255), key, linkedScope, pin, "synthetic test password"u8, salt, 1);
        VerifyPacked(renamed, 379);
        var reservation = new V8SequentialReservation(
            new(new(scope.DeploymentId, scope.VolumeId, scope.FileId!.Value, scope.KeyEpoch), 1),
            scope.OperationId, 1, V8SequentialSavePreparation.PlainChunkLimit, record);
        Assert.True(reservation.HasValidInitialNameShape);
        Assert.False((reservation with { InitialName = record with { EncryptedName = new byte[64] } }).HasValidInitialNameShape);
        Assert.False((reservation with { InitialName = record with { EncryptedName = new byte[320] } }).HasValidInitialNameShape);
        var unlink = V8NamespaceRecords.SealFileUnlink(record, 1, Guid.NewGuid(), pin,
            "synthetic test password"u8, salt, 1);
        Assert.True(V8NamespaceRecords.VerifyFileUnlink(unlink, pin, card));
        var directoryScope = scope with { FileId = null, ContentGeneration = 0 };
        var directory = V8NamespaceRecords.Seal(name, key, directoryScope, pin, "synthetic test password"u8, salt, 1);
        var remove = V8NamespaceRecords.SealDirectoryUnlink(directory, Guid.NewGuid(), pin, "synthetic test password"u8, salt, 1);
        Assert.True(V8NamespaceRecords.VerifyDirectoryUnlink(remove, pin, card));
        Assert.Throws<ArgumentException>(() => V8NamespaceRecords.Seal(name + "b", key, scope, pin, "synthetic test password"u8, salt, 1));

        void VerifyPacked(V8AuthenticatedNamespaceRecord signed, int expectedLength)
        {
            var m = signed.Mutation;
            var row = new V8NamespaceNodeRecord
            {
                DeploymentId = m.DeploymentId, VolumeId = m.VolumeId, NodeId = m.NodeId,
                NodeRevision = m.NodeRevision, KeyEpoch = m.KeyEpoch, FileId = m.FileId,
                ParentNodeId = m.ParentNodeId, NameLookupToken = signed.NameLookupToken,
                EncryptedName = V8AtomicNamedCreate.Pack(signed), OwnerNameSignature = signed.Signature
            };
            Assert.Equal(expectedLength, row.EncryptedName.Length);
            var unpacked = Assert.IsType<V8AuthenticatedNamespaceRecord>(V8AtomicNamedCreate.Unpack(row, signed.OwnerId));
            Assert.True(V8NamespaceRecords.Verify(m, pin, card, unpacked));
            Assert.Equal(signed.EncryptedName, unpacked.EncryptedName);
            row.EncryptedName = row.EncryptedName.Concat(new byte[1]).ToArray();
            Assert.Null(V8AtomicNamedCreate.Unpack(row, signed.OwnerId));
        }
    }

    [Fact]
    public void OwnerAndRecipientUseSameEncryptedRecordForPortableNamedFile()
    {
        var (scope, key, salt, card, pin) = Fixture();
        const string name = "資料-É.txt";
        var created = V8NamespaceRecords.Seal(name, key, scope, pin, "synthetic test password"u8, salt, 1);
        var wire = JsonSerializer.SerializeToUtf8Bytes(created);
        var imported = JsonSerializer.Deserialize<V8AuthenticatedNamespaceRecord>(wire)!;
        Assert.Equal(-1, imported.EncryptedName.AsSpan().IndexOf(Encoding.UTF8.GetBytes(name)));
        Assert.Equal(name, V8NamespaceRecords.Open(scope, pin, card, imported, key.ToArray()));
        Assert.True(V8NamespaceRecords.Verify(scope, pin, card, imported));
        var retryName = V8NamespaceRecords.Seal("資料-é.TXT", key, scope, pin, "synthetic test password"u8, salt, 1);
        Assert.Equal(created.NameLookupToken, retryName.NameLookupToken);
        Assert.NotEqual(Convert.ToHexString(created.EncryptedName), Convert.ToHexString(retryName.EncryptedName));
        var renamed = scope with { ParentNodeId = Guid.NewGuid(), NodeRevision = 2, OperationId = Guid.NewGuid() };
        var moved = V8NamespaceRecords.Seal(name, key, renamed, pin, "synthetic test password"u8, salt, 1);
        Assert.NotEqual(created.NameLookupToken, moved.NameLookupToken);
        Assert.Equal(name, V8NamespaceRecords.Open(renamed, pin, card, moved, key));
        Assert.False(V8NamespaceRecords.Verify(renamed, pin, card, created));
    }

    [Fact]
    public void VerificationRequiresEveryExpectedScopeFieldAndPin()
    {
        var (s, key, salt, card, pin) = Fixture();
        var record = V8NamespaceRecords.Seal("file.txt", key, s, pin, "synthetic test password"u8, salt, 1);
        V8NamespaceMutation[] wrong =
        [
            s with { DeploymentId = Guid.NewGuid() }, s with { VolumeId = Guid.NewGuid() },
            s with { NodeId = Guid.NewGuid() }, s with { ParentNodeId = Guid.NewGuid() },
            s with { FileId = Guid.NewGuid() }, s with { KeyEpoch = 2 },
            s with { NodeRevision = 2 }, s with { ContentGeneration = 2 },
            s with { OperationId = Guid.NewGuid() },
        ];
        foreach (var other in wrong)
            Assert.False(V8NamespaceRecords.Verify(other, pin, card, record with { Mutation = other }));
        Assert.False(V8NamespaceRecords.Verify(s, pin with { Fingerprint = new string('0', 64) }, card, record));
        Assert.ThrowsAny<CryptographicException>(() => V8NamespaceRecords.Open(s, pin, card, record, new byte[32]));
    }

    [Theory]
    [InlineData("a/b")]
    [InlineData("bad\\name")]
    [InlineData("CON .txt")]
    [InlineData("LPT²")]
    [InlineData("e\u0301.txt")]
    [InlineData("bad.")]
    public void NonportableComponentsAreNotSigned(string name)
    {
        var (scope, key, salt, card, pin) = Fixture();
        Assert.Throws<ArgumentException>(() =>
            V8NamespaceRecords.Seal(name, key, scope, pin, "synthetic test password"u8, salt, 1));
    }

    [Fact]
    public void LinkedNameSignsExactPredecessorAndRetainsLegacyWireShape()
    {
        var (firstScope, key, salt, card, pin) = Fixture();
        var first = V8NamespaceRecords.Seal("original.bin", key, firstScope, pin, "synthetic test password"u8, salt, 1);
        var alternate = V8NamespaceRecords.Seal("original.bin", key, firstScope, pin, "synthetic test password"u8, salt, 1);
        Assert.Equal(first.NameLookupToken, alternate.NameLookupToken);
        var priorDigest = V8NamespaceRecords.PreviousNameDigest(first);
        Assert.Equal(64, priorDigest.Length);
        Assert.NotEqual(priorDigest, V8NamespaceRecords.PreviousNameDigest(alternate));
        Assert.DoesNotContain("PreviousNameSha256", JsonSerializer.Serialize(first));
        var linkedScope = firstScope with { ParentNodeId = Guid.NewGuid(), NodeRevision = 2,
            OperationId = Guid.NewGuid(), PreviousNameSha256 = priorDigest };
        var moved = V8NamespaceRecords.Seal("moved.bin", key, linkedScope, pin, "synthetic test password"u8, salt, 1);
        var imported = JsonSerializer.Deserialize<V8AuthenticatedNamespaceRecord>(JsonSerializer.Serialize(moved))!;
        Assert.Equal(priorDigest, imported.Mutation.PreviousNameSha256);
        Assert.Equal("moved.bin", V8NamespaceRecords.Open(linkedScope, pin, card, imported, key));
        var substituted = linkedScope with { PreviousNameSha256 = V8NamespaceRecords.PreviousNameDigest(alternate) };
        Assert.False(V8NamespaceRecords.Verify(substituted, pin, card, imported with { Mutation = substituted }));
        Assert.False(V8NamespaceRecords.Verify(linkedScope with { PreviousNameSha256 = null }, pin, card,
            imported with { Mutation = linkedScope with { PreviousNameSha256 = null } }));
        Assert.Throws<ArgumentException>(() => V8NamespaceRecords.Seal("original.bin", key,
            firstScope with { PreviousNameSha256 = priorDigest }, pin, "synthetic test password"u8, salt, 1));
    }

    [Fact]
    public void GeneralUnlinkProofBindsExactNestedFrameAndIsDistinctFromLegacyRoot()
    {
        var (rootScope, key, salt, card, pin) = Fixture();
        var root = V8NamespaceRecords.Seal("root.bin", key, rootScope, pin, "synthetic test password"u8, salt, 1);
        var nestedScope = rootScope with { ParentNodeId = Guid.NewGuid(), NodeRevision = 2, ContentGeneration = 2,
            OperationId = Guid.NewGuid(), PreviousNameSha256 = V8NamespaceRecords.PreviousNameDigest(root) };
        var nested = V8NamespaceRecords.Seal("nested.bin", key, nestedScope, pin, "synthetic test password"u8, salt, 1);
        var general = V8NamespaceRecords.SealFileUnlink(nested, 3, Guid.NewGuid(), pin, "synthetic test password"u8, salt, 1);
        Assert.True(V8NamespaceRecords.VerifyFileUnlink(general, pin, card));
        Assert.False(V8NamespaceRecords.VerifyRootUnlink(general, pin, card));
        Assert.False(V8NamespaceRecords.VerifyFileUnlink(general with { PreviousName = root }, pin, card));
        Assert.False(V8NamespaceRecords.VerifyFileUnlink(general with { ObservedContentGeneration = 4 }, pin, card));
        Assert.Throws<ArgumentException>(() => V8NamespaceRecords.SealRootUnlink(nested, 3, Guid.NewGuid(),
            pin, "synthetic test password"u8, salt, 1));
        var legacy = V8NamespaceRecords.SealRootUnlink(root, 1, Guid.NewGuid(), pin, "synthetic test password"u8, salt, 1);
        Assert.True(V8NamespaceRecords.VerifyRootUnlink(legacy, pin, card));
        Assert.False(V8NamespaceRecords.VerifyFileUnlink(legacy, pin, card));
        var rootNew = V8NamespaceRecords.SealFileUnlink(root, 1, Guid.NewGuid(), pin, "synthetic test password"u8, salt, 1);
        Assert.True(V8NamespaceRecords.VerifyFileUnlink(rootNew, pin, card));
        Assert.False(V8NamespaceRecords.VerifyRootUnlink(rootNew, pin, card));
    }

    [Fact]
    public void DirectoryMoveAndTerminalProofUseDistinctIdentityAndLinkedStatement()
    {
        var (fileScope, key, salt, card, pin) = Fixture();
        var initial = fileScope with { FileId = null, ContentGeneration = 0, OperationId = fileScope.NodeId };
        var first = V8NamespaceRecords.Seal("directory", key, initial, pin, "synthetic test password"u8, salt, 1);
        var moved = initial with { NodeRevision = 2, ParentNodeId = Guid.NewGuid(), OperationId = Guid.NewGuid(),
            PreviousNameSha256 = V8NamespaceRecords.PreviousNameDigest(first) };
        var second = V8NamespaceRecords.Seal("moved", key, moved, pin, "synthetic test password"u8, salt, 1);
        Assert.Equal("moved", V8NamespaceRecords.Open(moved, pin, card, second, key));
        var terminal = V8NamespaceRecords.SealDirectoryUnlink(second, Guid.NewGuid(), pin, "synthetic test password"u8, salt, 1);
        Assert.True(V8NamespaceRecords.VerifyDirectoryUnlink(terminal, pin, card));
        Assert.False(V8NamespaceRecords.VerifyDirectoryUnlink(terminal with { PreviousName = first }, pin, card));
        Assert.False(V8NamespaceRecords.VerifyDirectoryUnlink(terminal with { OperationId = moved.OperationId }, pin, card));
        Assert.Throws<ArgumentException>(() => V8NamespaceRecords.SealFileUnlink(second, 1, Guid.NewGuid(),
            pin, "synthetic test password"u8, salt, 1));
    }

    [Fact]
    public void AtomicReplaceBindsExactSourceTransitionAndObservedDestinationUnlink()
    {
        var (scope, key, salt, card, pin) = Fixture();
        var source = V8NamespaceRecords.Seal("source.tmp", key, scope, pin, "synthetic test password"u8, salt, 1);
        var destinationScope = scope with { NodeId = Guid.NewGuid(), FileId = Guid.NewGuid(), OperationId = Guid.NewGuid() };
        var destination = V8NamespaceRecords.Seal("final.bin", key, destinationScope, pin, "synthetic test password"u8, salt, 1);
        var targetScope = scope with { NodeRevision = 2, ContentGeneration = 3, OperationId = Guid.NewGuid(),
            PreviousNameSha256 = V8NamespaceRecords.PreviousNameDigest(source), IsReplacement = true };
        var proposed = V8NamespaceRecords.Seal("final.bin", key, targetScope, pin, "synthetic test password"u8, salt, 1);
        var unlink = V8NamespaceRecords.SealFileReplacementUnlink(destination, 2, Guid.NewGuid(), targetScope.OperationId, pin, "synthetic test password"u8, salt, 1);
        var proof = V8NamespaceRecords.SealFileReplace(source, proposed, unlink, pin, "synthetic test password"u8, salt, 1);
        var wire = JsonSerializer.Deserialize<V8FileReplaceProof>(JsonSerializer.Serialize(proof))!;
        var verified = Assert.IsType<V8FileReplaceProof>(V8NamespaceRecords.VerifyFileReplace(wire, pin, card));
        Assert.Equal("final.bin", V8NamespaceRecords.Open(targetScope, pin, card, verified.Proposed, key));
        Assert.Equal(scope.FileId, verified.Proposed.Mutation.FileId);
        Assert.True(verified.Proposed.Mutation.IsReplacement);
        Assert.False(V8NamespaceRecords.Verify(targetScope with { IsReplacement = false }, pin, card,
            verified.Proposed with { Mutation = targetScope with { IsReplacement = false } }));
        Assert.False(V8NamespaceRecords.VerifyRootUnlink(verified.Destination, pin, card));
        Assert.False(V8NamespaceRecords.VerifyFileUnlink(verified.Destination, pin, card));
        Assert.False(V8NamespaceRecords.VerifyFileUnlink(verified.Destination with { ReplacementMoveOperationId = null }, pin, card));
        Assert.Equal(destinationScope.FileId, verified.Destination.PreviousName.Mutation.FileId);
        Assert.NotSame(wire.Source.Signature, verified.Source.Signature);
        Assert.NotSame(wire.Destination.Signature, verified.Destination.Signature);
        // A fresh, valid unlink for the same file and same generation is not the
        // exact unlink operation authorized by this compound proof.
        var differentUnlink = V8NamespaceRecords.SealFileReplacementUnlink(destination, 2, Guid.NewGuid(), targetScope.OperationId, pin,
            "synthetic test password"u8, salt, 1);
        Assert.True(V8NamespaceRecords.VerifyFileReplacementUnlink(differentUnlink, targetScope.OperationId, pin, card));
        Assert.False(V8NamespaceRecords.VerifyFileUnlink(differentUnlink, pin, card));
        Assert.False(V8NamespaceRecords.VerifyFileReplacementUnlink(differentUnlink, Guid.NewGuid(), pin, card));
        Assert.Null(V8NamespaceRecords.VerifyFileReplace(wire with { Destination = differentUnlink }, pin, card));
        var laterUnlink = V8NamespaceRecords.SealFileReplacementUnlink(destination, 3, unlink.OperationId, targetScope.OperationId, pin,
            "synthetic test password"u8, salt, 1);
        Assert.True(V8NamespaceRecords.VerifyFileReplacementUnlink(laterUnlink, targetScope.OperationId, pin, card));
        Assert.Null(V8NamespaceRecords.VerifyFileReplace(wire with { Destination = laterUnlink }, pin, card));
        var otherSignedFrame = V8NamespaceRecords.Seal("final.bin", key, targetScope, pin, "synthetic test password"u8, salt, 1);
        Assert.True(V8NamespaceRecords.Verify(targetScope, pin, card, otherSignedFrame));
        Assert.Null(V8NamespaceRecords.VerifyFileReplace(wire with { Proposed = otherSignedFrame }, pin, card));
        Assert.Null(V8NamespaceRecords.VerifyFileReplace(wire with { Signature = unlink.Signature }, pin, card));
        Assert.Null(V8NamespaceRecords.VerifyFileReplace(wire, pin with { Fingerprint = new string('0', 64) }, card));
        var wrongTarget = V8NamespaceRecords.Seal("unoccupied.bin", key, targetScope, pin, "synthetic test password"u8, salt, 1);
        Assert.Throws<ArgumentException>(() => V8NamespaceRecords.SealFileReplace(source, wrongTarget, unlink,
            pin, "synthetic test password"u8, salt, 1));
        var sameFileUnlink = V8NamespaceRecords.SealFileReplacementUnlink(source, 3, Guid.NewGuid(), targetScope.OperationId, pin, "synthetic test password"u8, salt, 1);
        Assert.Throws<ArgumentException>(() => V8NamespaceRecords.SealFileReplace(source, proposed, sameFileUnlink,
            pin, "synthetic test password"u8, salt, 1));
        wire.Proposed.Signature[0] ^= 1;
        Assert.Null(V8NamespaceRecords.VerifyFileReplace(wire, pin, card));
        Assert.NotNull(V8NamespaceRecords.VerifyFileReplace(verified, pin, card));
    }

    private static (V8NamespaceMutation, byte[], byte[], V8ContactIdentityCard, V8SlotSignerPin) Fixture()
    {
        var deployment = Guid.NewGuid();
        var mutation = new V8NamespaceMutation(deployment, Guid.NewGuid(), Guid.NewGuid(), null,
            Guid.NewGuid(), 1, 1, 1, Guid.NewGuid());
        var salt = V8CommunicationIdentity.CreateSalt();
        var signing = V8CommunicationIdentity.DerivePublicKey("synthetic test password"u8, salt, 1, deployment, "owner");
        var card = V8ContactIdentity.CreateCard(deployment, "owner", signing);
        return (mutation, RandomNumberGenerator.GetBytes(32), salt, card, new("owner", card.Fingerprint));
    }
}
