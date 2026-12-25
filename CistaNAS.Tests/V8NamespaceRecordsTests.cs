using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Tests;

public sealed class V8NamespaceRecordsTests
{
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
