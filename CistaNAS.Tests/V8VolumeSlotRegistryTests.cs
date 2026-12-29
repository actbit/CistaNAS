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
        Guid missing = Guid.NewGuid(), own = Guid.NewGuid(), unlisted = Guid.NewGuid();
        Assert.True(await Bootstrap(db, own));
        Assert.True(await Bootstrap(db, unlisted, "unlisted-owner"));
        Assert.Equal(V8AttachResult.Denied, await Attach(registry, missing));
        Assert.Equal(V8AttachResult.Denied, await Attach(registry, own, owner: "not-owner"));
        Assert.Equal(V8AttachResult.Denied, await Attach(registry, unlisted, owner: "unlisted-owner"));
        Assert.Equal(V8AttachResult.Denied, await Attach(registry, own, deployment: Guid.NewGuid()));
        Assert.Equal(V8AttachResult.Conflict, await Attach(registry, own, epoch: 2));
        Assert.Equal(V8AttachResult.Denied, await Attach(registry, own, policyGeneration: 2));
        Assert.Equal(V8AttachResult.Denied, await Attach(registry, own, ownerFingerprint: new string('F', 64)));
        Assert.Equal(V8AttachResult.Added, await Attach(registry, own));
        Assert.Equal(Envelope, await registry.ReadEnvelopeAsync(Deployment, Recipient, Slot, own, 1));
        Assert.Null(await registry.ReadEnvelopeAsync(Deployment, Owner, Slot, own, 1));
        Assert.Null(await registry.ReadEnvelopeAsync(Deployment, Recipient, Slot, own, 2));
        Assert.Null(await registry.ReadEnvelopeAsync(Guid.NewGuid(), Recipient, Slot, own, 1));
        Assert.Null(await registry.ReadEnvelopeAsync(Deployment, Recipient, Slot, missing, 1));
    }

    [Fact]
    public async Task EpochAndRetirementChangesFencePreviousGrants()
    {
        await using var fx = await ScratchDb.CreateAsync();
        await using var db = fx.Open();
        var registry = new V8VolumeSlotRegistry(db);
        var volume = Guid.NewGuid();
        var retired = Guid.NewGuid();
        Assert.True(await Define(registry, 3));
        Assert.True(await Bootstrap(db, volume));
        Assert.True(await Bootstrap(db, retired));
        Assert.Equal(V8AttachResult.Added, await Attach(registry, volume));
        Assert.Equal(V8AttachResult.Added, await Attach(registry, retired));

        await using var writer = fx.Open();
        var mutations = new V8VolumeAuthorityStore(writer);
        Assert.False(await mutations.AdvanceEpochAsync(Deployment, volume, Recipient, 1));
        Assert.False(await mutations.AdvanceEpochAsync(Guid.NewGuid(), volume, Owner, 1));
        Assert.True(await mutations.AdvanceEpochAsync(Deployment, volume, Owner, 1));
        Assert.False(await mutations.AdvanceEpochAsync(Deployment, volume, Owner, 1));
        Assert.Null(await registry.ReadEnvelopeAsync(Deployment, Recipient, Slot, volume, 1));
        Assert.Null(await registry.ReadEnvelopeAsync(Deployment, Recipient, Slot, volume, 2));
        Assert.Equal(V8AttachResult.Conflict, await Attach(registry, volume));

        Assert.True(await mutations.RetireAsync(Deployment, retired, Owner, 1));
        Assert.False(await mutations.PublishNewAsync(Deployment, retired, Owner));
        Assert.Null(await registry.ReadEnvelopeAsync(Deployment, Recipient, Slot, retired, 1));
        Assert.Equal(V8AttachResult.Denied, await Attach(registry, retired));
        Assert.Equal(2, await db.V8VolumeSlots.Select(s => s.VolumeCount).SingleAsync());
        Assert.True(await registry.RevokeOwnAttachmentAsync(Deployment, Recipient, Slot, retired));
        Assert.Equal(1, await db.V8VolumeSlots.Select(s => s.VolumeCount).SingleAsync());
    }

    [Fact]
    public async Task AConcurrentEpochAdvanceCannotLeaveTheOldGrantReadable()
    {
        await using var fx = await ScratchDb.CreateAsync();
        Guid volume = Guid.NewGuid();
        await using (var seed = fx.Open())
        {
            Assert.True(await Define(new(seed), 1));
            Assert.True(await Bootstrap(seed, volume));
        }

        using var barrier = new Barrier(2);
        var grant = Task.Run(async () =>
        {
            await using var db = fx.Open();
            if (!barrier.SignalAndWait(TimeSpan.FromSeconds(10))) throw new TimeoutException();
            return await Attach(new(db), volume);
        });
        var advance = Task.Run(async () =>
        {
            await using var db = fx.Open();
            if (!barrier.SignalAndWait(TimeSpan.FromSeconds(10))) throw new TimeoutException();
            return await new V8VolumeAuthorityStore(db).AdvanceEpochAsync(Deployment, volume, Owner, 1);
        });
        Assert.True(await advance);
        var status = await grant;
        Assert.Contains(status, new[] { V8AttachResult.Added, V8AttachResult.Conflict });
        await using var check = fx.Open();
        Assert.Equal(status == V8AttachResult.Added ? 1 : 0, await check.V8VolumeSlots.Select(s => s.VolumeCount).SingleAsync());
        Assert.Null(await new V8VolumeSlotRegistry(check).ReadEnvelopeAsync(Deployment, Recipient, Slot, volume, 1));
    }

    [Fact]
    public async Task CountsDistinctVolumesAndOnlyRecipientCanReleaseCapacity()
    {
        await using var fx = await ScratchDb.CreateAsync();
        await using var db = fx.Open();
        var registry = new V8VolumeSlotRegistry(db);
        Assert.True(await Define(registry, 2));
        Guid first = Guid.NewGuid(), second = Guid.NewGuid(), third = Guid.NewGuid();
        foreach (Guid volume in new[] { first, second, third })
            Assert.True(await Bootstrap(db, volume));
        Assert.Equal(V8AttachResult.Added, await Attach(registry, first));
        Assert.Equal(V8AttachResult.AlreadyAttached, await Attach(registry, first));
        Assert.Equal(V8AttachResult.Added, await Attach(registry, second));
        Assert.Equal(V8AttachResult.LimitReached, await Attach(registry, third));
        Assert.Equal(V8AttachResult.AlreadyAttached, await Attach(registry, first));
        Assert.False(await registry.RevokeOwnAttachmentAsync(Deployment, Owner, Slot, first));
        Assert.True(await registry.RevokeOwnAttachmentAsync(Deployment, Recipient, Slot, first));
        Assert.Null(await registry.ReadEnvelopeAsync(Deployment, Recipient, Slot, first, 1));
        Assert.Equal(V8AttachResult.Conflict, await Attach(registry, first));
        Assert.Equal(V8AttachResult.Added, await Attach(registry, third));
        Assert.Equal(Envelope, await registry.ReadEnvelopeAsync(Deployment, Recipient, Slot, second, 1));
        Assert.Equal(2, await db.V8VolumeSlots.Select(s => s.VolumeCount).SingleAsync());
    }

    [Fact]
    public async Task ConcurrentVolumeAddsCannotBothTakeTheLastPlace()
    {
        await using var fx = await ScratchDb.CreateAsync();
        Guid first = Guid.NewGuid(), second = Guid.NewGuid();
        await using (var db = fx.Open())
        {
            Assert.True(await Define(new(db), 1));
            Assert.True(await Bootstrap(db, first));
            Assert.True(await Bootstrap(db, second));
        }
        using var barrier = new Barrier(2);
        async Task<V8AttachResult> AddOne(Guid id)
        {
            await using var db = fx.Open();
            if (!barrier.SignalAndWait(TimeSpan.FromSeconds(10))) throw new TimeoutException();
            return await Attach(new(db), id);
        }

        var results = await Task.WhenAll(Task.Run(() => AddOne(first)), Task.Run(() => AddOne(second)));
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

    [Fact]
    public async Task ExplicitSlotCapacityAndAllowlistBoundariesRetainExistingRegistrations()
    {
        await using var fx = await ScratchDb.CreateAsync();
        await using var db = fx.Open();
        var registry = new V8VolumeSlotRegistry(db);
        byte[] signer = RecipientSigner.GetPublicKey().GetEncoded();
        Assert.True(await Define(registry, 1));
        Guid first = Guid.NewGuid(), second = Guid.NewGuid();
        Assert.True(await Bootstrap(db, first)); Assert.True(await Bootstrap(db, second));
        Assert.Equal(V8AttachResult.Added, await Attach(registry, first));
        Assert.Equal(V8AttachResult.LimitReached, await Attach(registry, second));
        Assert.Equal(Envelope, await registry.ReadEnvelopeAsync(Deployment, Recipient, Slot, first, 1));
        Assert.Null(await registry.ReadEnvelopeAsync(Deployment, Recipient, Slot, second, 1));
        Assert.Equal(1, await db.V8VolumeSlots.Where(x => x.SlotId == Slot).Select(x => x.VolumeCount).SingleAsync());
        Console.WriteLine("V8_RISK_SLOT ID=R-206 LIMIT=1 FIRST_ATTACHMENT_RETAINED SECOND_REFUSED EXACT_COUNT");

        Guid maxSlot = Guid.NewGuid();
        Assert.True(await Define(registry, 1024, maxSlot));
        var readMax = Assert.IsType<V8ReceiverSlotRegistration>(await registry.ReadOwnAsync(Recipient, Deployment, maxSlot, default));
        Assert.Equal(1024, readMax.Policy.MaxVolumes);
        Assert.True(V8SlotSignatures.VerifyPolicy(readMax.Policy, readMax.PolicySignature, RecipientPin, signer, Deployment, maxSlot, 1));
        Console.WriteLine("V8_RISK_SLOT ID=R-207 LIMIT=1024 SIGNED_REGISTRATION_EXACT_READBACK");

        foreach (int invalidMax in new[] { 0, 1025 })
        {
            var valid = Policy(1, Guid.NewGuid());
            var malformed = valid with { MaxVolumes = invalidMax };
            byte[] validSignature = V8SlotSignatures.SignPolicy(valid, RecipientSigner);
            Assert.Throws<ArgumentException>(() => V8SlotSignatures.SignPolicy(malformed, RecipientSigner));
            Assert.False(await registry.DefineAsync(Recipient, Deployment, malformed, validSignature, RecipientPin, signer, Key.Value,
                [V8SlotSignatures.SignUserSetEntry(valid, OwnerPin, RecipientSigner)]));
            Assert.Null(await registry.ReadOwnAsync(Recipient, Deployment, malformed.SlotId, default));
            Console.WriteLine($"V8_RISK_SLOT ID={(invalidMax == 0 ? "R-205" : "R-208")} LIMIT={invalidMax} INVALID_SIGNING_AND_REGISTRY_REFUSED");
        }

        V8SlotSignerPin[] members = Enumerable.Range(0, 65).Select(i => new V8SlotSignerPin(
            $"synthetic-member-{i:D2}", Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes($"fixture-member-{i:D2}"))))).ToArray();
        foreach (int count in new[] { 0, 1, 64 })
        {
            var policy = Policy(1, Guid.NewGuid()) with { Owners = members.Take(count).ToArray() };
            byte[] signed = V8SlotSignatures.SignPolicy(policy, RecipientSigner);
            var entries = policy.Owners.Select(m => V8SlotSignatures.SignUserSetEntry(policy, m, RecipientSigner)).ToArray();
            Assert.True(await registry.DefineAsync(Recipient, Deployment, policy, signed, RecipientPin, signer, Key.Value, entries));
            var actual = Assert.IsType<V8ReceiverSlotRegistration>(await registry.ReadOwnAsync(Recipient, Deployment, policy.SlotId, default));
            Assert.Equal(count, actual.UserSet.Count);
            Assert.True(V8SlotSignatures.VerifyPolicy(actual.Policy, actual.PolicySignature, RecipientPin, signer, Deployment, policy.SlotId, 1));
            Assert.All(actual.UserSet, e => Assert.True(V8SlotSignatures.VerifyUserSetEntry(actual.Policy, e, RecipientPin, signer)));
            Console.WriteLine($"V8_RISK_SLOT ID=R-204 OWNERS={count} SIGNED_POLICY_AND_EACH_ENTRY_EXACT");
        }
        var valid64 = Policy(1, Guid.NewGuid()) with { Owners = members.Take(64).ToArray() };
        var invalid65 = valid64 with { Owners = members };
        Assert.Throws<ArgumentException>(() => V8SlotSignatures.SignPolicy(invalid65, RecipientSigner));
        Assert.False(await registry.DefineAsync(Recipient, Deployment, invalid65, V8SlotSignatures.SignPolicy(valid64, RecipientSigner),
            RecipientPin, signer, Key.Value, valid64.Owners.Select(m => V8SlotSignatures.SignUserSetEntry(valid64, m, RecipientSigner)).ToArray()));
        Assert.Null(await registry.ReadOwnAsync(Recipient, Deployment, invalid65.SlotId, default));
        Assert.Equal(5, await db.V8VolumeSlots.CountAsync());
        Assert.Equal(67, await db.Set<V8SlotAllowedOwner>().CountAsync());
        Assert.Single(await db.Set<V8SlotVolume>().AsNoTracking().ToArrayAsync());
        Assert.Equal(Envelope, await registry.ReadEnvelopeAsync(Deployment, Recipient, Slot, first, 1));
        Console.WriteLine("V8_RISK_SLOT ID=R-204 OWNERS=65 INVALID_SIGNING_AND_REGISTRY_REFUSED PRIOR_OWNERS_AND_ATTACHMENT_EXACT");
    }

    [Fact]
    public async Task SparseLegacyAuthorityIsNeverEligibleForAttachmentOrReadback()
    {
        await using var fx = await ScratchDb.CreateAsync();
        await using var db = fx.Open();
        var registry = new V8VolumeSlotRegistry(db);
        Guid sparse = Guid.NewGuid();
        Assert.True(await Define(registry, 1));
        Assert.True(await new V8VolumeAuthorityStore(db).PublishNewAsync(Deployment, sparse, Owner));
        Assert.Equal(V8AttachResult.Denied, await Attach(registry, sparse));
        Assert.Equal(0, await db.V8VolumeSlots.Select(s => s.VolumeCount).SingleAsync());
        db.Add(new V8SlotVolume { SlotId = Slot, VolumeId = sparse, OwnerId = Owner, Epoch = 1, SignedEnvelope = Envelope });
        await db.SaveChangesAsync();
        Assert.Null(await registry.ReadEnvelopeAsync(Deployment, Recipient, Slot, sparse, 1));
    }

    private static async Task<bool> Bootstrap(AppDbContext db, Guid id, string owner = Owner)
        => await new V8VolumeBootstrap(db).CreateAsync(Deployment, owner, id,
            new V8OwnerPasswordWrap("password", new("argon2id", 600_000, 65_536, 4, 4, new byte[16]),
                new("aes-256-gcm", new byte[12], new byte[32], new byte[16]))) == V8BootstrapResult.Created;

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
    private static Task<V8AttachResult> Attach(V8VolumeSlotRegistry registry, Guid volume, int epoch = 1,
        string owner = Owner, Guid? deployment = null, int policyGeneration = 1, string? ownerFingerprint = null)
        => registry.CommitVerifiedAttachmentAsync(deployment ?? Deployment, owner, volume, Slot, Fingerprint,
            ownerFingerprint ?? OwnerPin.Fingerprint, policyGeneration, epoch, Envelope);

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
