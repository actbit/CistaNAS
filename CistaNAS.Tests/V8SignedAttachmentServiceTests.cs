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
        var publicKey = V8SlotIdentity.DerivePublicKey("synthetic slot fixture", new byte[V8SlotIdentity.SaltSize], 1, slot, recipient);
        var policy = new V8SlotPolicy(deployment, slot, recipient, SHA256.HashData(publicKey),
            new byte[V8SlotIdentity.SaltSize], 1, 1, 1, [new(owner, o.Card.Fingerprint)]);
        var signed = V8CommunicationIdentity.SignPolicy(recipientSecret, r.Salt, 1, deployment, new(recipient, r.Card.Fingerprint), policy);
        Assert.True(await slots.DefineAsync(recipient, deployment, policy, signed.Signature,
            new(recipient, r.Card.Fingerprint), r.Card.SigningPublicKey, publicKey, signed.UserSet));

        var statement = new V8SlotAttachment(deployment, slot, recipient, owner, volume, 1, V8SlotSignatures.GetPolicyDigest(policy), 1, [7, 11]);
        V8SignedOwnerAttachment Sign(V8SlotAttachment value) =>
            new(value, V8CommunicationIdentity.SignAttachment(ownerSecret, o.Salt, 1, deployment, new(owner, o.Card.Fingerprint), value));
        var request = Sign(statement);
        Task<V8AttachResult> Attach(V8SignedOwnerAttachment value) => service.AttachAsync(deployment, owner, volume, slot, value);

        Assert.Equal(V8AttachResult.Denied, await Attach(request)); // No enrolled owner.
        Assert.Equal(V8EnrollmentResult.Created, await identities.RegisterOwnAsync(deployment, owner, o, default));
        Assert.Equal(V8AttachResult.Denied, await Attach(request)); // No server-owned volume.
        Assert.True(await authorities.PublishNewAsync(deployment, volume, owner));
        Assert.Equal(V8AttachResult.Denied, await service.AttachAsync(deployment, recipient, volume, slot, request));
        Assert.Equal(V8AttachResult.Denied, await Attach(request with { Attachment = statement with { DeploymentId = Guid.NewGuid() } }));
        Assert.Equal(V8AttachResult.Denied, await Attach(Sign(statement with { SlotId = Guid.NewGuid() })));
        Assert.Equal(V8AttachResult.Denied, await Attach(Sign(statement with { VolumeId = Guid.NewGuid() })));
        Assert.Equal(V8AttachResult.Denied, await Attach(Sign(statement with { SlotPolicySha256 = new byte[32] })));
        Assert.Equal(V8AttachResult.Denied, await Attach(request with { Signature = new byte[request.Signature.Length] }));
        Assert.Equal(V8AttachResult.Conflict, await Attach(Sign(statement with { KeyEpoch = 2 })));
        Assert.Empty(await db.Set<V8SlotVolume>().ToListAsync());

        Assert.Equal(V8AttachResult.Added, await Attach(request));
        Assert.Equal(V8AttachResult.AlreadyAttached, await Attach(request));
        Assert.Equal(V8AttachResult.Conflict, await Attach(Sign(statement with { EncryptedKeyEnvelope = [12] })));
        var row = Assert.Single(await db.Set<V8SlotVolume>().ToListAsync());
        Assert.Equal(request.Signature, JsonSerializer.Deserialize<V8SignedOwnerAttachment>(row.SignedEnvelope)!.Signature);
        Assert.Equal(1, (await db.V8VolumeSlots.SingleAsync()).VolumeCount);
        Assert.True(await authorities.AdvanceEpochAsync(deployment, volume, owner, previousEpoch: 1));
        Assert.Equal(V8AttachResult.Conflict, await Attach(request)); // Formerly valid epoch is stale.
        Assert.Equal(1, (await db.V8VolumeSlots.SingleAsync()).VolumeCount);
    }
}
