using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Tests;

public sealed class V8RecipientFileReadServiceTests
{
    [Theory]
    [InlineData("revoke")]
    [InlineData("epoch")]
    [InlineData("retire")]
    public async Task OnlyCurrentRecipientCanOpenVerifiedCiphertextBeforeAuthorityChanges(string change)
    {
        const string owner = "recipient-read-owner";
        const string recipient = "recipient-read-reader";
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(50));
        var ct = deadline.Token;
        var root = Directory.CreateTempSubdirectory("v8-recipient-read-");
        byte[] ownerSecret = "synthetic test owner identity"u8.ToArray();
        byte[] recipientSecret = "synthetic test recipient identity"u8.ToArray();
        byte[] slotSecret = "synthetic test slot fixture"u8.ToArray();
        byte[] group = RandomNumberGenerator.GetBytes(32);
        byte[] dek = RandomNumberGenerator.GetBytes(32);
        try
        {
            var options = new DbContextOptionsBuilder<AppDbContext>().UseSqlite(
                $"Data Source={Path.Combine(root.FullName, "read.db")};Pooling=False",
                b => b.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite")).Options;
            await using var db = new AppDbContext(options);
            await db.Database.MigrateAsync(ct);
            var scope = new V8FileDekContext(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1);
            Guid slotId = Guid.NewGuid();
            var wrap = new V8OwnerPasswordWrap("password", new("argon2id", 600_000, 65_536, 4, 4, new byte[16]),
                new("aes-256-gcm", new byte[12], new byte[32], new byte[16]));
            Assert.Equal(V8BootstrapResult.Created, await new V8VolumeBootstrap(db)
                .CreateAsync(scope.DeploymentId, owner, scope.VolumeId, wrap, ct));
            db.Users.AddRange(new ApplicationUser { Id = owner, UserName = owner },
                new ApplicationUser { Id = recipient, UserName = recipient });
            await db.SaveChangesAsync(ct);

            var identities = new V8SigningIdentityRegistry(db);
            var o = V8CommunicationIdentity.CreateEnrollment(ownerSecret, V8CommunicationIdentity.CreateSalt(), 1,
                scope.DeploymentId, owner);
            var r = V8CommunicationIdentity.CreateEnrollment(recipientSecret, V8CommunicationIdentity.CreateSalt(), 1,
                scope.DeploymentId, recipient);
            Assert.Equal(V8EnrollmentResult.Created, await identities.RegisterOwnAsync(scope.DeploymentId, owner, o, ct));
            Assert.Equal(V8EnrollmentResult.Created, await identities.RegisterOwnAsync(scope.DeploymentId, recipient, r, ct));

            var salt = new byte[V8SlotIdentity.SaltSize];
            var slotKey = V8SlotIdentity.DerivePublicKey(slotSecret, salt, 1, slotId, recipient);
            var policy = new V8SlotPolicy(scope.DeploymentId, slotId, recipient, SHA256.HashData(slotKey),
                salt, 1, 1, 1, [new(owner, o.Card.Fingerprint)]);
            var recipientPin = new V8SlotSignerPin(recipient, r.Card.Fingerprint);
            var signedPolicy = V8CommunicationIdentity.SignPolicy(recipientSecret, r.Salt, 1, scope.DeploymentId,
                recipientPin, policy);
            var slots = new V8VolumeSlotRegistry(db);
            Assert.True(await slots.DefineAsync(recipient, scope.DeploymentId, policy, signedPolicy.Signature,
                recipientPin, r.Card.SigningPublicKey, slotKey, signedPolicy.UserSet, ct));
            var slotScope = new V8SlotGroupKeyScope(scope.DeploymentId, slotId, scope.VolumeId, owner, 1, 1,
                V8SlotSignatures.GetPolicyDigest(policy));
            var attachment = V8SlotGroupKeyEnvelope.WrapForOwner(group, slotScope, policy,
                signedPolicy.Signature, recipientPin, r.Card.SigningPublicKey, slotKey);
            var signedAttachment = new V8SignedOwnerAttachment(attachment, V8CommunicationIdentity.SignAttachment(
                ownerSecret, o.Salt, 1, scope.DeploymentId, new(owner, o.Card.Fingerprint), attachment));
            var signedService = new V8SignedAttachmentService(identities, slots);

            var store = new LocalStorageProvider(Path.Combine(root.FullName, "objects"), true);
            var staging = new V8EncryptedObjectStaging(new V8FileDescriptorStore(db), store);
            var reader = new V8RecipientFileReadService(db, store);
            byte[][] plaintext = [RandomNumberGenerator.GetBytes(64 * 1024 + 3), RandomNumberGenerator.GetBytes(31 * 1024 + 7)];
            var chunks = plaintext.Select(p => Encrypt(p, dek))
                .Select(b => new V8EncryptedChunk(b, b.Length, SHA256.HashData(b))).ToArray();
            byte[] metadata = Encrypt("synthetic private metadata"u8.ToArray(), dek);
            var typedDek = V8FileDekRecords.Wrap(dek, group, scope);
            Assert.Equal(V8DescriptorWriteResult.Written,
                (await staging.StageAndPublishAsync(scope, owner, Guid.NewGuid(), 0, metadata, typedDek, chunks, ct)).Status);
            Assert.Null(await reader.DescribeAsync(scope, recipient, slotId, 1, ct)); // Valid slot without a grant.
            Assert.Equal(V8AttachResult.Added,
                await signedService.AttachAsync(scope.DeploymentId, owner, scope.VolumeId, slotId, signedAttachment, ct));

            Assert.Null(await reader.ReadAsync(scope, owner, slotId, 1, ct));
            Assert.Null(await reader.DescribeAsync(scope, "other-account", slotId, 1, ct));
            Assert.Null(await reader.DescribeAsync(scope with { DeploymentId = Guid.NewGuid() }, recipient, slotId, 1, ct));
            Assert.Null(await reader.DescribeAsync(scope with { FileId = Guid.NewGuid() }, recipient, slotId, 1, ct));
            Assert.Null(await reader.DescribeAsync(scope, recipient, Guid.NewGuid(), 1, ct));
            Assert.Null(await reader.DescribeAsync(scope, recipient, slotId, 2, ct));

            // Real signed slot delivery is opened only by the synthetic recipient, then
            // the client's DEK unwrap and per-chunk AEAD, never the server.
            var storedSigned = JsonSerializer.Deserialize<V8SignedOwnerAttachment>(
                (await slots.ReadEnvelopeAsync(scope.DeploymentId, recipient, slotId, scope.VolumeId, 1, ct))!)!;
            byte[] receivedGroup = V8SlotGroupKeyEnvelope.OpenForRecipient(slotSecret, slotScope, policy,
                signedPolicy.Signature, recipientPin, r.Card.SigningPublicKey, slotKey,
                storedSigned.Attachment, storedSigned.Signature, o.Card.SigningPublicKey);
            try
            {
                Assert.Equal(group, receivedGroup);
                await VerifyAsync(1);
                long generation = 1;
                if (change == "revoke")
                {
                    // An authority row or legacy grant alone is not a bootstrapped V8 volume.
                    await db.V8VolumeAuthorities.ExecuteUpdateAsync(u => u.SetProperty(v => v.ProtocolVersion, (int?)null), ct);
                    Assert.Null(await reader.DescribeAsync(scope, recipient, slotId, 1, ct));
                    await db.V8VolumeAuthorities.ExecuteUpdateAsync(u => u.SetProperty(v => v.ProtocolVersion, 8), ct);

                    // Receipt and descriptor must not mix even if the DB is made inconsistent.
                    var receipt = await db.Set<V8SaveOperationReceipt>().AsNoTracking().SingleAsync(ct);
                    await db.Set<V8SaveOperationReceipt>().ExecuteUpdateAsync(u =>
                        u.SetProperty(p => p.IntentSha256, new byte[32]), ct);
                    Assert.Null(await reader.DescribeAsync(scope, recipient, slotId, 1, ct));
                    await db.Set<V8SaveOperationReceipt>().ExecuteUpdateAsync(u =>
                        u.SetProperty(p => p.IntentSha256, receipt.IntentSha256), ct);

                    var bad = storedSigned with { Signature = new byte[storedSigned.Signature.Length] };
                    byte[] badBytes = JsonSerializer.SerializeToUtf8Bytes(bad);
                    byte[] validBytes = JsonSerializer.SerializeToUtf8Bytes(storedSigned);
                    await db.Set<V8SlotVolume>().ExecuteUpdateAsync(u => u.SetProperty(p => p.SignedEnvelope, badBytes), ct);
                    Assert.Null(await reader.DescribeAsync(scope, recipient, slotId, 1, ct));
                    await db.Set<V8SlotVolume>().ExecuteUpdateAsync(u => u.SetProperty(p => p.SignedEnvelope, validBytes), ct);

                    Assert.Equal(V8DescriptorWriteResult.Written,
                        (await staging.StageAndPublishAsync(scope, owner, Guid.NewGuid(), 1, metadata, typedDek, chunks, ct)).Status);
                    Assert.Null(await reader.ReadAsync(scope, recipient, slotId, 1, ct));
                    await VerifyAsync(2);
                    generation = 2;
                    Assert.True(await slots.RevokeOwnAttachmentAsync(scope.DeploymentId, recipient, slotId, scope.VolumeId, ct));
                }
                else
                {
                    var authority = new V8VolumeAuthorityStore(db);
                    Assert.True(change == "epoch"
                        ? await authority.AdvanceEpochAsync(scope.DeploymentId, scope.VolumeId, owner, 1, ct)
                        : await authority.RetireAsync(scope.DeploymentId, scope.VolumeId, owner, 1, ct));
                }

                Assert.Null(await reader.DescribeAsync(scope, recipient, slotId, generation, ct));
                Assert.Null(await reader.ReadAsync(scope, recipient, slotId, generation, ct));
                if (change == "epoch")
                    Assert.Null(await reader.DescribeAsync(scope with { KeyEpoch = 2 }, recipient, slotId, generation, ct));
                Assert.True((await store.ListAsync(null, ct)).Count >= 2); // Authorization is not deletion.

                async Task VerifyAsync(long expectedGeneration)
                {
                    var file = Assert.IsType<V8StagedEncryptedFile>(
                        await reader.ReadAsync(scope, recipient, slotId, expectedGeneration, ct));
                    Assert.Equal(expectedGeneration, file.Descriptor.Generation);
                    Assert.Equal(metadata, file.Descriptor.EncryptedMetadata);
                    byte[] receivedDek = V8FileDekRecords.Unwrap(file.Descriptor.Dek, receivedGroup, scope);
                    try
                    {
                        using var combined = new MemoryStream();
                        Assert.Equal(2, file.Chunks.Count);
                        for (int i = 0; i < file.Chunks.Count; i++)
                        {
                            Assert.Equal(chunks[i].Sha256, SHA256.HashData(file.Chunks[i]));
                            byte[] received = Decrypt(file.Chunks[i], receivedDek);
                            Assert.Equal(plaintext[i], received);
                            combined.Write(received);
                        }
                        Assert.Equal(SHA256.HashData(plaintext.SelectMany(x => x).ToArray()),
                            SHA256.HashData(combined.ToArray()));
                    }
                    finally { CryptographicOperations.ZeroMemory(receivedDek); }
                }
            }
            finally { CryptographicOperations.ZeroMemory(receivedGroup); }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ownerSecret);
            CryptographicOperations.ZeroMemory(recipientSecret);
            CryptographicOperations.ZeroMemory(slotSecret);
            CryptographicOperations.ZeroMemory(group);
            CryptographicOperations.ZeroMemory(dek);
            root.Delete(recursive: true);
        }
    }

    private static byte[] Encrypt(byte[] plain, byte[] key)
    {
        byte[] result = new byte[28 + plain.Length];
        RandomNumberGenerator.Fill(result.AsSpan(0, 12));
        using var aead = new AesGcm(key, 16);
        aead.Encrypt(result.AsSpan(0, 12), plain, result.AsSpan(28), result.AsSpan(12, 16));
        return result;
    }

    private static byte[] Decrypt(byte[] wire, byte[] key)
    {
        byte[] plain = new byte[wire.Length - 28];
        using var aead = new AesGcm(key, 16);
        aead.Decrypt(wire.AsSpan(0, 12), wire.AsSpan(28), wire.AsSpan(12, 16), plain);
        return plain;
    }
}
