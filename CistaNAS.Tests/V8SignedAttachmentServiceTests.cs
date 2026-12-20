using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Tests;

public sealed class V8SignedAttachmentServiceTests
{
    [Fact]
    public async Task ValidSignaturesDoNotReplaceCanonicalVolumeAuthority()
    {
        const string owner = "stable-owner";
        const string recipient = "stable-recipient";
        var deployment = Guid.NewGuid();
        var volume = Guid.NewGuid();
        var slot = Guid.NewGuid();
        await using var sql = new SqliteConnection("Data Source=:memory:");
        await sql.OpenAsync();
        await using var db = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>().UseSqlite(sql).Options);
        await db.Database.EnsureCreatedAsync();
        db.Users.AddRange(new ApplicationUser { Id = owner, UserName = owner },
            new ApplicationUser { Id = recipient, UserName = recipient });
        await db.SaveChangesAsync();

        var identities = new V8SigningIdentityRegistry(db);
        var slots = new V8VolumeSlotRegistry(db);
        var service = new V8SignedAttachmentService(identities, slots);
        var authorities = new V8VolumeAuthorityStore(db);
        var ownerSecret = "synthetic attachment owner words"u8.ToArray();
        var recipientSecret = "synthetic attachment recipient words"u8.ToArray();
        var o = V8CommunicationIdentity.CreateEnrollment(ownerSecret, V8CommunicationIdentity.CreateSalt(), 1, deployment, owner);
        var r = V8CommunicationIdentity.CreateEnrollment(recipientSecret, V8CommunicationIdentity.CreateSalt(), 1, deployment, recipient);
        Assert.Equal(V8EnrollmentResult.Created, await identities.RegisterOwnAsync(deployment, recipient, r, default));
        byte[] slotSecret = "synthetic slot fixture"u8.ToArray();
        var publicKey = V8SlotIdentity.DerivePublicKey(slotSecret, new byte[V8SlotIdentity.SaltSize], 1, slot, recipient);
        var policy = new V8SlotPolicy(deployment, slot, recipient, SHA256.HashData(publicKey),
            new byte[V8SlotIdentity.SaltSize], 1, 1, 1, [new(owner, o.Card.Fingerprint)]);
        var signed = V8CommunicationIdentity.SignPolicy(recipientSecret, r.Salt, 1, deployment, new(recipient, r.Card.Fingerprint), policy);
        Assert.True(await slots.DefineAsync(recipient, deployment, policy, signed.Signature,
            new(recipient, r.Card.Fingerprint), r.Card.SigningPublicKey, publicKey, signed.UserSet));

        var scope = new V8SlotGroupKeyScope(deployment, slot, volume, owner, 1, 1, V8SlotSignatures.GetPolicyDigest(policy));
        var recipientPin = new V8SlotSignerPin(recipient, r.Card.Fingerprint);
        using var material = V8OwnerPasswordBootstrap.Create(new(deployment, volume, owner, 8, 1), "fixture owner volume"u8);
        V8SlotAttachment Wrap(V8SlotGroupKeyScope input) => V8SlotGroupKeyEnvelope.WrapForOwner(material.GroupKey.Borrow(), input,
            policy, signed.Signature, recipientPin, r.Card.SigningPublicKey, publicKey);
        var statement = Wrap(scope);
        V8SignedOwnerAttachment Sign(V8SlotAttachment value) =>
            new(value, V8CommunicationIdentity.SignAttachment(ownerSecret, o.Salt, 1, deployment, new(owner, o.Card.Fingerprint), value));
        var request = Sign(statement);
        Task<V8AttachResult> Attach(V8SignedOwnerAttachment value) => service.AttachAsync(deployment, owner, volume, slot, value);

        Assert.Equal(V8AttachResult.Denied, await Attach(request)); // No enrolled owner.
        Assert.Equal(V8EnrollmentResult.Created, await identities.RegisterOwnAsync(deployment, owner, o, default));
        Assert.Equal(V8AttachResult.Denied, await Attach(request)); // No server-owned volume.
        Assert.Equal(V8BootstrapResult.Created,
            await new V8VolumeBootstrap(db).CreateAsync(deployment, owner, volume, material.PasswordWrap));
        Assert.Equal(V8AttachResult.Denied, await service.AttachAsync(deployment, recipient, volume, slot, request));
        Assert.Equal(V8AttachResult.Denied, await Attach(request with { Attachment = statement with { DeploymentId = Guid.NewGuid() } }));
        Assert.Equal(V8AttachResult.Denied, await Attach(Sign(statement with { SlotId = Guid.NewGuid() })));
        Assert.Equal(V8AttachResult.Denied, await Attach(Sign(statement with { VolumeId = Guid.NewGuid() })));
        Assert.Equal(V8AttachResult.Denied, await Attach(Sign(statement with { SlotPolicySha256 = new byte[32] })));
        Assert.Equal(V8AttachResult.Denied, await Attach(request with { Signature = new byte[request.Signature.Length] }));
        Assert.Equal(V8AttachResult.Conflict, await Attach(Sign(Wrap(scope with { KeyEpoch = 2 }))));
        var unsupportedVersion = (byte[])statement.EncryptedKeyEnvelope.Clone();
        unsupportedVersion[3] = 2;
        Assert.Equal(V8AttachResult.Conflict, await Attach(Sign(statement with { EncryptedKeyEnvelope = unsupportedVersion })));
        Assert.Equal(V8AttachResult.Conflict, await Attach(Sign(statement with { EncryptedKeyEnvelope = statement.EncryptedKeyEnvelope[..^1] })));
        Assert.Equal(V8AttachResult.Conflict, await Attach(Sign(statement with { EncryptedKeyEnvelope = [.. statement.EncryptedKeyEnvelope, 0] })));
        Assert.Empty(await db.Set<V8SlotVolume>().ToListAsync());

        Assert.Equal(V8AttachResult.Added, await Attach(request));
        Assert.Equal(V8AttachResult.AlreadyAttached, await Attach(request));
        Assert.Equal(V8AttachResult.Conflict, await Attach(Sign(Wrap(scope))));
        Assert.Single(await db.Set<V8SlotVolume>().ToListAsync());
        Assert.Null(await slots.ReadEnvelopeAsync(deployment, owner, slot, volume, 1));
        var stored = Assert.IsType<V8SignedOwnerAttachment>(JsonSerializer.Deserialize<V8SignedOwnerAttachment>(
            (await slots.ReadEnvelopeAsync(deployment, recipient, slot, volume, 1))!));
        Assert.Equal(request.Signature, stored.Signature);
        Assert.Equal(statement.EncryptedKeyEnvelope, stored.Attachment.EncryptedKeyEnvelope);
        var restored = V8SlotGroupKeyEnvelope.OpenForRecipient(slotSecret, scope, policy, signed.Signature,
            recipientPin, r.Card.SigningPublicKey, publicKey, stored.Attachment, stored.Signature, o.Card.SigningPublicKey);
        try { Assert.True(CryptographicOperations.FixedTimeEquals(material.GroupKey.Borrow(), restored)); }
        finally
        {
            CryptographicOperations.ZeroMemory(restored);
            CryptographicOperations.ZeroMemory(slotSecret);
            CryptographicOperations.ZeroMemory(ownerSecret);
            CryptographicOperations.ZeroMemory(recipientSecret);
        }
        Assert.Equal(1, (await db.V8VolumeSlots.SingleAsync()).VolumeCount);
        Assert.True(await authorities.AdvanceEpochAsync(deployment, volume, owner, previousEpoch: 1));
        Assert.Equal(V8AttachResult.Conflict, await Attach(request)); // Formerly valid epoch is stale.
        Assert.Null(await slots.ReadEnvelopeAsync(deployment, recipient, slot, volume, 1));
        Assert.Equal(1, (await db.V8VolumeSlots.SingleAsync()).VolumeCount);
    }
}
