using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Tests;

public sealed class V8VolumeSlotRegistryTests
{
    private const string Recipient = "synthetic-recipient";
    private const string Owner = "synthetic-owner";
    private static readonly Guid Slot = Guid.Parse("e7189b3b-31b6-47f0-9f32-038cfacb7fcb");
    private static readonly byte[] Salt = new byte[V8SlotIdentity.SaltSize];
    private static readonly Lazy<byte[]> Key = new(() => V8SlotIdentity.DerivePublicKey("test passphrase", Salt, 1, Slot, Recipient));
    private static string Fingerprint => Convert.ToHexString(SHA256.HashData(Key.Value));
    private static readonly byte[] Envelope = [5, 17, 23];

    [Fact]
    public async Task RecipientCanCreateMoreThanOneSlotBeforeVolumesExist()
    {
        await using var fx = await ScratchDb.CreateAsync();
        await using var db = fx.Open();
        var registry = new V8VolumeSlotRegistry(db);
        Assert.True(await Define(registry, 2));
        Assert.True(await registry.DefineAsync(Recipient, Guid.NewGuid(), 1, Salt, Key.Value, 3, [Owner]));
        Assert.False(await registry.DefineAsync("other-user", Slot, 1, Salt, Key.Value, 99, ["other-user"]));
        Assert.Equal(2, await db.V8VolumeSlots.CountAsync(s => s.RecipientId == Recipient));
        Assert.Equal(0, await db.Set<V8SlotVolume>().CountAsync());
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

    private static V8AttachAuthority Authority(Guid volume) => new(Owner, volume, Owner, true, 3);
    private static Task<bool> Define(V8VolumeSlotRegistry registry, int max)
        => registry.DefineAsync(Recipient, Slot, 1, Salt, Key.Value, max, [Owner]);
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
