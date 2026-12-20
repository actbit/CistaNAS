using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using Microsoft.EntityFrameworkCore;
using Org.BouncyCastle.Crypto.Parameters;

namespace CistaNAS.Tests;

public sealed class V8VolumeSlotRegistryTests
{
    private const string Recipient = "synthetic-recipient";
    private const string Owner = "synthetic-owner";
    private static readonly Guid Slot = Guid.Parse("e7189b3b-31b6-47f0-9f32-038cfacb7fcb");
    private static readonly byte[] Salt = new byte[V8SlotIdentity.SaltSize];
    private static readonly Lazy<byte[]> Key = new(() => V8SlotIdentity.DerivePublicKey("test passphrase", Salt, 1, Slot, Recipient));
    private static readonly Guid Deployment = Guid.Parse("947c0319-34e7-406c-9db4-9e5ba63c082b");
    private static readonly MLDsaPrivateKeyParameters RecipientSigner = NewSigner();
    private static readonly MLDsaPrivateKeyParameters OwnerSigner = NewSigner();
    private static readonly V8SlotSignerPin RecipientPin =
        new(Recipient, V8SlotSignatures.GetFingerprint(RecipientSigner.GetPublicKey().GetEncoded()));
    private static readonly V8SlotSignerPin OwnerPin =
        new(Owner, V8SlotSignatures.GetFingerprint(OwnerSigner.GetPublicKey().GetEncoded()));
    private static MLDsaPrivateKeyParameters NewSigner() =>
        MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_65, RandomNumberGenerator.GetBytes(32));
    private static string Fingerprint => Convert.ToHexString(SHA256.HashData(Key.Value));
    private static readonly byte[] Envelope = [5, 17, 23];

    [Fact]
    public async Task RecipientCanCreateMoreThanOneSlotBeforeVolumesExist()
    {
        await using var fx = await ScratchDb.CreateAsync();
        await using var db = fx.Open();
        var registry = new V8VolumeSlotRegistry(db);
        Assert.True(await Define(registry, 2));
        Assert.True(await Define(registry, 3, Guid.NewGuid()));
        Assert.False(await Define(registry, 99, Slot, authenticatedId: "other-user"));
        Assert.Equal(2, await db.V8VolumeSlots.CountAsync(s => s.RecipientId == Recipient));
        Assert.Equal(0, await db.Set<V8SlotVolume>().CountAsync());
    }

    [Fact]
    public async Task StoredPoliciesAreReturnedOnlyToTheirRecipientAndDeployment()
    {
        await using var fx = await ScratchDb.CreateAsync();
        await using (var db = fx.Open())
        {
            var registry = new V8VolumeSlotRegistry(db);
            Assert.True(await Define(registry, 2));
            Assert.True(await Define(registry, 3, Guid.NewGuid()));
        }

        await using var fresh = fx.Open();
        var reader = new V8VolumeSlotRegistry(fresh);
        Assert.Empty(await reader.ListOwnAsync(Owner, Deployment, 0, 25, default));
        Assert.Empty(await reader.ListOwnAsync(Recipient, Guid.NewGuid(), 0, 25, default));
        Assert.Null(await reader.ReadOwnAsync(Owner, Deployment, Slot, default));
        Assert.Null(await reader.ReadOwnAsync(Recipient, Guid.NewGuid(), Slot, default));

        var page1 = Assert.Single(await reader.ListOwnAsync(Recipient, Deployment, 0, 1, default));
        var page2 = Assert.Single(await reader.ListOwnAsync(Recipient, Deployment, 1, 1, default));
        Assert.NotEqual(page1.SlotId, page2.SlotId);
        Assert.Empty(await reader.ListOwnAsync(Recipient, Deployment, 2, 1, default));

        var saved = Assert.IsType<V8ReceiverSlotRegistration>(
            await reader.ReadOwnAsync(Recipient, Deployment, Slot, default));
        byte[] signer = RecipientSigner.GetPublicKey().GetEncoded();
        Assert.Equal(2, saved.Policy.MaxVolumes);
        Assert.Equal(Key.Value, saved.SlotEncryptionPublicKey);
        Assert.True(V8SlotSignatures.VerifyPolicy(saved.Policy, saved.PolicySignature, RecipientPin, signer, Deployment, Slot, 1));
        Assert.True(V8SlotSignatures.VerifyUserSetEntry(saved.Policy, Assert.Single(saved.UserSet), RecipientPin, signer));
        Assert.Equal(0, await fresh.Set<V8SlotVolume>().CountAsync());
    }

    [Fact]
    public async Task RequiresBothVolumeOwnershipAndRecipientAllowlist()
    {
        await using var fx = await ScratchDb.CreateAsync();
        await using var db = fx.Open();
        var registry = new V8VolumeSlotRegistry(db);
        Assert.True(await Define(registry, 2));
        Guid volume = Guid.NewGuid();
        Assert.Equal(V8AttachResult.Denied, await registry.AttachAsync(
            Authority(volume) with { OwnerId = "other-owner" }, Slot, Fingerprint, 3, Envelope));
        Assert.Equal(V8AttachResult.Denied, await registry.AttachAsync(
            Authority(volume) with { ActorId = "unlisted-owner", OwnerId = "unlisted-owner" }, Slot, Fingerprint, 3, Envelope));
        Assert.Equal(V8AttachResult.Denied, await registry.AttachAsync(
            Authority(volume) with { IsV8 = false }, Slot, Fingerprint, 3, Envelope));
        Assert.Equal(V8AttachResult.Conflict, await registry.AttachAsync(
            Authority(volume), Slot, Fingerprint, 2, Envelope));
        Assert.Equal(V8AttachResult.Added, await Attach(registry, volume));
        Assert.Equal(Envelope, await registry.ReadEnvelopeAsync(Recipient, Slot, volume, 3));
        Assert.Null(await registry.ReadEnvelopeAsync(Owner, Slot, volume, 3));
        Assert.Null(await registry.ReadEnvelopeAsync(Recipient, Slot, volume, 4));
        Assert.Null(await registry.ReadEnvelopeAsync(Recipient, Slot, Guid.NewGuid(), 3));
    }

    [Fact]
    public async Task CountsDistinctVolumesAndOnlyRecipientCanReleaseCapacity()
    {
        await using var fx = await ScratchDb.CreateAsync();
        await using var db = fx.Open();
        var registry = new V8VolumeSlotRegistry(db);
        Assert.True(await Define(registry, 2));
        Guid first = Guid.NewGuid(), second = Guid.NewGuid(), third = Guid.NewGuid();
        Assert.Equal(V8AttachResult.Added, await Attach(registry, first));
        Assert.Equal(V8AttachResult.AlreadyAttached, await Attach(registry, first));
        Assert.Equal(V8AttachResult.Added, await Attach(registry, second));
        Assert.Equal(V8AttachResult.LimitReached, await Attach(registry, third));
        Assert.Equal(V8AttachResult.AlreadyAttached, await Attach(registry, first));
        Assert.False(await registry.RevokeOwnAttachmentAsync(Owner, Slot, first));
        Assert.True(await registry.RevokeOwnAttachmentAsync(Recipient, Slot, first));
        Assert.Null(await registry.ReadEnvelopeAsync(Recipient, Slot, first, 3));
        Assert.Equal(V8AttachResult.Conflict, await Attach(registry, first));
        Assert.Equal(V8AttachResult.Added, await Attach(registry, third));
        Assert.Equal(Envelope, await registry.ReadEnvelopeAsync(Recipient, Slot, second, 3));
        Assert.Equal(2, await db.V8VolumeSlots.Select(s => s.VolumeCount).SingleAsync());
    }

    [Fact]
    public async Task ConcurrentVolumeAddsCannotBothTakeTheLastPlace()
    {
        await using var fx = await ScratchDb.CreateAsync();
        await using (var db = fx.Open()) Assert.True(await Define(new(db), 1));
        using var barrier = new Barrier(2);
        async Task<V8AttachResult> AddOne()
        {
            await using var db = fx.Open();
            if (!barrier.SignalAndWait(TimeSpan.FromSeconds(10))) throw new TimeoutException();
            return await Attach(new(db), Guid.NewGuid());
        }

        var results = await Task.WhenAll(Task.Run(AddOne), Task.Run(AddOne));
        Assert.Contains(V8AttachResult.Added, results);
        Assert.Contains(V8AttachResult.LimitReached, results);
        await using var check = fx.Open();
        Assert.Equal(1, await check.V8VolumeSlots.Select(s => s.VolumeCount).SingleAsync());
        Assert.Equal(1, await check.Set<V8SlotVolume>().CountAsync());
    }

    [Fact]
    public async Task StoresSignedPairsAndRejectsChangedOrCrossSlotEntries()
    {
        await using var fx = await ScratchDb.CreateAsync();
        await using var db = fx.Open();
        var registry = new V8VolumeSlotRegistry(db);
        var policy = Policy(2, Slot);
        var entry = V8SlotSignatures.SignUserSetEntry(policy, OwnerPin, RecipientSigner);
        var altered = entry with { Fingerprint = new string('F', 64) };
        Assert.False(await Define(registry, 2, Slot, entry: altered));
        Assert.False(await Define(registry, 2, Guid.NewGuid(), entry: entry));
        Assert.Equal(0, await db.V8VolumeSlots.CountAsync());
        Assert.True(await Define(registry, 2, Slot, entry: entry));

        var saved = await db.Set<V8SlotAllowedOwner>().AsNoTracking().SingleAsync();
        Assert.Equal(Owner, saved.OwnerId);
        Assert.Equal(OwnerPin.Fingerprint, saved.SigningFingerprint);
        Assert.Equal(entry.Signature, saved.EntrySignature);
        var slot = await db.V8VolumeSlots.AsNoTracking().SingleAsync();
        Assert.True(V8SlotSignatures.VerifyPolicy(policy, slot.PolicySignature, RecipientPin,
            RecipientSigner.GetPublicKey().GetEncoded(), Deployment, Slot, 1));
    }

    private static V8AttachAuthority Authority(Guid volume) => new(Owner, volume, Owner, true, 3);
    private static V8SlotPolicy Policy(int max, Guid slotId)
        => new(Deployment, slotId, Recipient, SHA256.HashData(Key.Value), Salt, 1, max, 1, [OwnerPin]);
    private static Task<bool> Define(V8VolumeSlotRegistry registry, int max, Guid? slotId = null,
        string authenticatedId = Recipient, V8SignedUserSetEntry? entry = null)
    {
        var policy = Policy(max, slotId ?? Slot);
        var signature = V8SlotSignatures.SignPolicy(policy, RecipientSigner);
        return registry.DefineAsync(authenticatedId, Deployment, policy, signature, RecipientPin,
            RecipientSigner.GetPublicKey().GetEncoded(), Key.Value,
            [entry ?? V8SlotSignatures.SignUserSetEntry(policy, OwnerPin, RecipientSigner)]);
    }
    private static Task<V8AttachResult> Attach(V8VolumeSlotRegistry registry, Guid volume)
        => registry.AttachAsync(Authority(volume), Slot, Fingerprint, 3, Envelope);

    private sealed class ScratchDb(string path, DbContextOptions<AppDbContext> options) : IAsyncDisposable
    {
        public static async Task<ScratchDb> CreateAsync()
        {
            string path = Path.Combine(Path.GetTempPath(), "cistanas-v8-slot-" + Guid.NewGuid().ToString("N"));
            var fx = new ScratchDb(path, new DbContextOptionsBuilder<AppDbContext>()
                .UseSqlite("Data Source=" + path + ";Pooling=False;Default Timeout=20").Options);
            await using var db = fx.Open();
            await db.Database.EnsureCreatedAsync();
            return fx;
        }
        public AppDbContext Open() => new(options);
        public ValueTask DisposeAsync()
        {
            File.Delete(path);
            return ValueTask.CompletedTask;
        }
    }
}
