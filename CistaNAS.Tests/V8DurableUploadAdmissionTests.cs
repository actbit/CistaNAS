using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace CistaNAS.Tests;

public sealed class V8DurableUploadAdmissionTests
{
    private const string Owner = "stable-v8-owner";

    [Fact]
    public async Task SQLiteUpgradeAndRacingReservationsAndOrdinalsChargeExactlyOnce()
    {
        using var f = await Fixture.StartAsync();
        var clock = new Clock();
        var limits = new V8AdmissionLimits(1, 1024, 3, 4096);
        var first = f.Plan([128, 32]);
        Task<V8AdmissionResult> Reserve(V8AdmissionPlan p) => f.Run(x => x.BeginAsync(p, Owner), limits, clock);
        var alternatives = Enumerable.Range(0, 6).Select(_ => f.Plan([128, 32])).ToArray();
        var seen = await Race(alternatives.Select(p => (Func<Task<V8AdmissionResult>>)(() => Reserve(p))).ToArray());
        Assert.Single(seen, r => r == V8AdmissionResult.Bound);
        Assert.Equal(5, seen.Count(r => r == V8AdmissionResult.Capacity));
        var winner = alternatives[Array.IndexOf(seen, V8AdmissionResult.Bound)];

        var same = await Race(() => Reserve(winner), () => Reserve(winner));
        Assert.All(same, r => Assert.Equal(V8AdmissionResult.AlreadyBound, r));
        Assert.Equal(V8AdmissionResult.Conflict, await Reserve(winner with { EncryptedMetadata = [9] }));
        Assert.Equal(V8AdmissionResult.Conflict, await Reserve(winner with { CiphertextLengths = [127, 33] }));
        var hash = SHA256.HashData(new byte[128]);
        var zero = new V8AdmissionOrdinal(winner.Scope, winner.SaveId, 0, 128, hash);
        Task<V8AdmissionResult> Bind(V8AdmissionOrdinal ord) => f.Run(x => x.BindOrdinalAsync(ord, Owner), limits, clock);
        var binds = await Race(() => Bind(zero), () => Bind(zero));
        Assert.Single(binds, r => r == V8AdmissionResult.Bound);
        Assert.Single(binds, r => r == V8AdmissionResult.AlreadyBound);
        Assert.Equal(V8AdmissionResult.Conflict, await Bind(zero with { Sha256 = SHA256.HashData(new byte[] { 1, 9 }) }));
        Assert.Equal(V8AdmissionResult.Conflict, await Bind(zero with { Length = 127 }));
        Assert.Equal(V8AdmissionResult.Conflict, await Bind(zero with { Ordinal = 2 }));
        Assert.Equal(V8AdmissionResult.Denied, await f.Run(x => x.BindOrdinalAsync(zero, "another-owner"), limits, clock));
        Assert.Equal(V8AdmissionResult.Conflict, await Bind(new(first.Scope, first.SaveId, 0, 128, hash)));

        // Fresh contexts prove these are durable bindings, not an in-memory lock table.
        await using var read = f.Open();
        var row = await read.Set<V8UploadAdmissionRecord>().AsNoTracking().SingleAsync();
        Assert.Equal(160L, row.ReservedBytes);
        var ordinal = await read.Set<V8UploadOrdinalRecord>().AsNoTracking().SingleAsync();
        Assert.Equal(winner.SaveId, ordinal.SaveId);
        Assert.Equal(hash, ordinal.CiphertextSha256);
        Assert.Empty(await read.Set<V8SaveOperationReceipt>().ToListAsync());
        Assert.Empty(await read.Set<V8FileDescriptorRecord>().ToListAsync());
    }

    [Fact]
    public async Task ActiveByteCapAndIrreversibleExpiryDoNotDropRetainedCharge()
    {
        using var f = await Fixture.StartAsync();
        var clock = new Clock();
        var limits = new V8AdmissionLimits(4, 150, 8, 256);
        var a = f.Plan([128]);
        var b = f.Plan([128]);
        var c = f.Plan([1]);
        Task<V8AdmissionResult> Reserve(V8AdmissionPlan p) => f.Run(x => x.BeginAsync(p, Owner), limits, clock);
        Assert.Equal(V8AdmissionResult.Bound, await Reserve(a));
        Assert.Equal(V8AdmissionResult.Capacity, await Reserve(b)); // active bytes, not count.
        var createdAt = clock.Now;
        clock.Now += TimeSpan.FromMinutes(1);
        Assert.Equal(V8AdmissionResult.Bound, await Reserve(b));
        Assert.Equal(V8AdmissionResult.Expired, await Reserve(a));
        clock.Now = createdAt; // once persisted, an observed expiry cannot reactivate.
        Assert.Equal(V8AdmissionResult.Expired, await f.Run(
            x => x.BindOrdinalAsync(new(a.Scope, a.SaveId, 0, 128, SHA256.HashData(new byte[128])), Owner), limits, clock));
        clock.Now = createdAt.AddMinutes(3);
        Assert.Equal(V8AdmissionResult.Capacity, await Reserve(c)); // retained bytes despite no active saves.
        await using var read = f.Open();
        var rows = await read.Set<V8UploadAdmissionRecord>().AsNoTracking().ToListAsync();
        Assert.Equal(2, rows.Count);
        Assert.All(rows, row => Assert.True(row.IsExpired));
        Assert.Equal(256L, rows.Sum(x => x.ReservedBytes));
    }

    [Fact]
    public async Task StaleFileGenerationAndRetiredAuthorityCannotBindMoreOrdinals()
    {
        using var f = await Fixture.StartAsync();
        var clock = new Clock();
        var limits = V8AdmissionLimits.Default;
        var plan = f.Plan([96, 48]);
        Assert.Equal(V8AdmissionResult.Bound, await f.Run(x => x.BeginAsync(plan, Owner), limits, clock));
        var stamp = new V8AdmissionOrdinal(plan.Scope, plan.SaveId, 0, 96, SHA256.HashData(new byte[96]));
        Assert.Equal(V8AdmissionResult.Bound, await f.Run(x => x.BindOrdinalAsync(stamp, Owner), limits, clock));
        await using (var changed = f.Open())
            Assert.Equal(V8DescriptorWriteResult.Written, await new V8FileDescriptorStore(changed)
                .WriteOwnAsync(plan.Scope, Owner, 0, plan.EncryptedMetadata, plan.Dek));
        var second = stamp with { Ordinal = 1, Length = 48, Sha256 = SHA256.HashData(new byte[48]) };
        Assert.Equal(V8AdmissionResult.StaleGeneration, await f.Run(x => x.BindOrdinalAsync(second, Owner), limits, clock));
        await using (var retired = f.Open())
            await retired.V8VolumeAuthorities.ExecuteUpdateAsync(u => u.SetProperty(x => x.IsRetired, true));
        Assert.Equal(V8AdmissionResult.Denied, await f.Run(x => x.BindOrdinalAsync(second, Owner), limits, clock));
        Assert.Equal(V8AdmissionResult.Denied, await f.Run(x => x.BeginAsync(f.Plan([1]), Owner), limits, clock));
        await using var read = f.Open();
        Assert.Single(await read.Set<V8UploadOrdinalRecord>().ToListAsync());
        Assert.Empty(await read.Set<V8SaveOperationReceipt>().ToListAsync());
    }

    [Fact]
    public async Task RealLocalStagePublishesOnlyExactCompletePlanAndReplaysOneGeneration()
    {
        using var f = await Fixture.StartAsync();
        await using var db = f.Open();
        var storage = f.Storage();
        var clock = new Clock();
        var descriptors = new V8FileDescriptorStore(db);
        var staging = new V8AdmittedObjectStaging(new(db, clock: clock), descriptors, storage);
        byte[][] bodies = [RandomNumberGenerator.GetBytes(16384), RandomNumberGenerator.GetBytes(77)];
        var plan = f.Plan(bodies.Select(b => b.Length).ToArray());
        var manifest = new V8StagedObjectManifest(plan.SaveId,
            bodies.Select((b, i) => new V8StagedObjectReference(i, b.Length, SHA256.HashData(b))).ToArray());
        Assert.Equal(V8AdmissionResult.Bound, await staging.BeginAsync(plan, Owner));
        Task<V8AdmissionResult> Put(int i) => staging.StageOrdinalAsync(
            new(plan.Scope, plan.SaveId, i, bodies[i].Length, manifest.Chunks[i].Sha256), Owner, bodies[i]);
        Assert.Equal(V8AdmissionResult.Bound, await Put(0));
        Assert.Equal(V8AdmissionResult.AlreadyBound, await Put(0));
        Assert.Equal(V8DescriptorWriteResult.Conflict, (await staging.PublishAsync(plan, Owner, manifest)).Status);
        Assert.Null(await descriptors.ReadCommittedOwnAsync(plan.Scope, Owner, 1));
        Assert.Empty(await db.Set<V8SaveOperationReceipt>().ToListAsync());

        var other = RandomNumberGenerator.GetBytes(bodies[0].Length);
        Assert.Equal(V8AdmissionResult.Conflict, await staging.StageOrdinalAsync(
            new(plan.Scope, plan.SaveId, 0, other.Length, SHA256.HashData(other)), Owner, other));
        Assert.Equal(V8AdmissionResult.Bound, await Put(1));
        Assert.Equal(V8DescriptorWriteResult.Conflict, (await staging.PublishAsync(
            plan with { EncryptedMetadata = [10] }, Owner, manifest)).Status);

        var prehashed = new V8EncryptedObjectStaging(descriptors, storage);
        Assert.Equal(V8DescriptorWriteResult.Conflict, (await prehashed.StageAndPublishAsync(plan.Scope, Owner,
            plan.SaveId, 0, plan.EncryptedMetadata, plan.Dek, bodies.Select((b, i) =>
                new V8EncryptedChunk(b, b.Length, manifest.Chunks[i].Sha256)).ToArray())).Status);

        long rev = (await db.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision!.Value;
        Assert.Equal(new V8StagedSaveResult(V8DescriptorWriteResult.Written, 1), await staging.PublishAsync(plan, Owner, manifest));
        clock.Now += TimeSpan.FromMinutes(10);
        await using var reloaded = f.Open();
        var after = new V8FileDescriptorStore(reloaded);
        var retry = new V8AdmittedObjectStaging(new(reloaded, clock: clock), after, storage);
        Assert.Equal(new V8StagedSaveResult(V8DescriptorWriteResult.AlreadyWritten, 1), await retry.PublishAsync(plan, Owner, manifest));
        Assert.Equal(rev + 1, (await reloaded.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
        var file = await new V8EncryptedObjectStaging(after, storage).ReadOwnAsync(plan.Scope, Owner, 1);
        Assert.NotNull(file);
        Assert.Equal(SHA256.HashData(bodies.SelectMany(b => b).ToArray()),
            SHA256.HashData(file.Chunks.SelectMany(b => b).ToArray()));
        Assert.Equal(bodies.Sum(x => x.Length), (await reloaded.Set<V8UploadAdmissionRecord>().SingleAsync()).ReservedBytes);
        Assert.Equal(1, (await reloaded.Set<V8SaveOperationReceipt>().SingleAsync()).CompletedGeneration);
    }

    [Fact]
    public async Task BoundOrdinalWithoutObjectAndCancelledCommitLeaveNoGenerationAndCanResume()
    {
        using var f = await Fixture.StartAsync();
        await using var db = f.Open();
        var local = f.Storage();
        var storage = new CopyObservedStorage(local, db);
        var admission = new V8DurableUploadAdmission(db, clock: new Clock());
        var descriptors = new V8FileDescriptorStore(db);
        var staging = new V8AdmittedObjectStaging(admission, descriptors, storage);
        byte[] body = RandomNumberGenerator.GetBytes(97);
        var plan = f.Plan([body.Length]);
        byte[] hash = SHA256.HashData(body);
        var ordinal = new V8AdmissionOrdinal(plan.Scope, plan.SaveId, 0, body.Length, hash);
        var manifest = new V8StagedObjectManifest(plan.SaveId, [new(0, body.Length, hash)]);
        Assert.Equal(V8AdmissionResult.Bound, await staging.BeginAsync(plan, Owner));
        Assert.Equal(V8AdmissionResult.Bound, await admission.BindOrdinalAsync(ordinal, Owner));
        await Assert.ThrowsAsync<IOException>(() => staging.PublishAsync(plan, Owner, manifest));
        Assert.Empty(await db.Set<V8FileDescriptorRecord>().ToListAsync());

        Assert.Equal(V8AdmissionResult.AlreadyBound, await staging.StageOrdinalAsync(ordinal, Owner, body));
        using var cancel = new CancellationTokenSource();
        storage.AfterRead = () => { cancel.Cancel(); return Task.CompletedTask; };
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => staging.PublishAsync(plan, Owner, manifest, cancel.Token));
        Assert.Empty(await db.Set<V8SaveOperationReceipt>().ToListAsync());
        Assert.Null(await descriptors.ReadCommittedOwnAsync(plan.Scope, Owner, 1));
        storage.AfterRead = null;
        Assert.Equal(V8DescriptorWriteResult.Written, (await staging.PublishAsync(plan, Owner, manifest)).Status);
    }

    [Fact]
    public async Task WrongExistingImmutableObjectCannotBeOverwrittenOrPublished()
    {
        using var f = await Fixture.StartAsync();
        await using var db = f.Open();
        var storage = f.Storage();
        var descriptors = new V8FileDescriptorStore(db);
        var staging = new V8AdmittedObjectStaging(new(db), descriptors, storage);
        var plan = f.Plan([13]);
        byte[] body = Enumerable.Repeat((byte)42, 13).ToArray(), wrong = new byte[13];
        var manifest = new V8StagedObjectManifest(plan.SaveId, [new(0, 13, SHA256.HashData(body))]);
        Assert.Equal(V8AdmissionResult.Bound, await staging.BeginAsync(plan, Owner));
        string key = manifest.Key(plan.Scope, 0);
        using var source = new MemoryStream(wrong, writable: false);
        Assert.True(await storage.TryCreateImmutableAsync(key, source));
        await Assert.ThrowsAsync<IOException>(() => staging.StageOrdinalAsync(
            new(plan.Scope, plan.SaveId, 0, 13, manifest.Chunks[0].Sha256), Owner, body));
        await Assert.ThrowsAsync<IOException>(() => staging.PublishAsync(plan, Owner, manifest));
        Assert.Equal(wrong, await storage.ReadAsync(key));
        Assert.Empty(await db.Set<V8SaveOperationReceipt>().ToListAsync());
    }

    [Theory]
    [InlineData("expiry")]
    [InlineData("authority")]
    [InlineData("generation")]
    public async Task CanonicalFenceRechecksAfterLocalObjectReadback(string change)
    {
        using var f = await Fixture.StartAsync();
        await using var db = f.Open();
        var clock = new Clock();
        var local = f.Storage();
        var storage = new CopyObservedStorage(local, db);
        var staging = new V8AdmittedObjectStaging(new(db, clock: clock), new(db), storage);
        byte[] body = RandomNumberGenerator.GetBytes(97);
        var plan = f.Plan([body.Length]);
        byte[] hash = SHA256.HashData(body);
        var manifest = new V8StagedObjectManifest(plan.SaveId, [new(0, body.Length, hash)]);
        Assert.Equal(V8AdmissionResult.Bound, await staging.BeginAsync(plan, Owner));
        Assert.Equal(V8AdmissionResult.Bound, await staging.StageOrdinalAsync(
            new(plan.Scope, plan.SaveId, 0, body.Length, hash), Owner, body));
        storage.AfterRead = async () =>
        {
            await using var competing = f.Open();
            if (change == "expiry") clock.Now += TimeSpan.FromMinutes(6);
            else if (change == "authority")
                await competing.V8VolumeAuthorities.ExecuteUpdateAsync(x => x.SetProperty(y => y.IsRetired, true));
            else
            {
                var secondId = Guid.NewGuid();
                var older = new V8EncryptedObjectStaging(new(competing), local);
                Assert.Equal(V8DescriptorWriteResult.Written, (await older.StageAndPublishAsync(plan.Scope, Owner,
                    secondId, 0, [42], plan.Dek, [new(body, body.Length, hash)])).Status);
            }
        };
        Assert.Equal(change == "authority" ? V8DescriptorWriteResult.Denied : V8DescriptorWriteResult.Conflict,
            (await staging.PublishAsync(plan, Owner, manifest)).Status);
        Assert.False(await db.Set<V8SaveOperationReceipt>().AnyAsync(x => x.SaveId == plan.SaveId));
        var anchor = await db.Set<V8UploadAdmissionRecord>().SingleAsync();
        Assert.Equal(change == "expiry", anchor.IsExpired);
        Assert.Equal(body.Length, anchor.ReservedBytes);
        if (change == "generation")
            Assert.Equal(new byte[] { 42 }, (await db.Set<V8FileDescriptorRecord>().SingleAsync()).EncryptedMetadata);
        else Assert.Empty(await db.Set<V8FileDescriptorRecord>().ToListAsync());
    }

    private sealed class CopyObservedStorage(LocalStorageProvider local, AppDbContext db) : IStorageProvider
    {
        internal Func<Task>? AfterRead;
        public bool SupportsImmutableCreate => local.SupportsImmutableCreate;
        public async Task<bool> CopyToAsync(string key, Stream dest, CancellationToken ct)
        {
            Assert.Null(db.Database.CurrentTransaction);
            bool found = await local.CopyToAsync(key, dest, ct);
            if (AfterRead is not null) await AfterRead();
            return found;
        }
        public Task<bool> TryCreateImmutableAsync(string key, Stream content, CancellationToken ct)
        {
            Assert.Null(db.Database.CurrentTransaction);
            return local.TryCreateImmutableAsync(key, content, ct);
        }
        public Task<byte[]?> ReadAsync(string p, CancellationToken ct) => local.ReadAsync(p, ct);
        public Task WriteAsync(string p, Stream s, CancellationToken ct) => throw new NotSupportedException();
        public Task WriteAtomicAsync(string p, Stream s, CancellationToken ct) => throw new NotSupportedException();
        public Task DeleteAsync(string p, CancellationToken ct) => throw new NotSupportedException();
        public Task<bool> ExistsAsync(string p, CancellationToken ct) => local.ExistsAsync(p, ct);
        public Task<IReadOnlyList<string>> ListAsync(string? p, CancellationToken ct) => local.ListAsync(p, ct);
        public Task<IDisposable> AcquireLockAsync(string p, CancellationToken ct) => throw new NotSupportedException();
        public void RemoveLock(string p) => throw new NotSupportedException();
    }

    private static async Task<V8AdmissionResult[]> Race(params Func<Task<V8AdmissionResult>>[] work)
    {
        var begin = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int entered = 0;
        var tasks = work.Select(w => Task.Run(async () =>
        {
            if (Interlocked.Increment(ref entered) == work.Length) ready.TrySetResult();
            await begin.Task;
            return await w();
        })).ToArray();
        try { await ready.Task.WaitAsync(TimeSpan.FromSeconds(5)); }
        finally { begin.TrySetResult(); }
        return await Task.WhenAll(tasks).WaitAsync(TimeSpan.FromSeconds(30));
    }

    private sealed class Clock : TimeProvider
    {
        internal DateTimeOffset Now = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class Fixture : IDisposable
    {
        private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("v8-durable-admission-");
        private readonly Guid _deployment = Guid.NewGuid(), _volume = Guid.NewGuid();
        private readonly byte[] _group = RandomNumberGenerator.GetBytes(32), _key = RandomNumberGenerator.GetBytes(32);
        internal LocalStorageProvider Storage() => new(Path.Combine(_dir.FullName, "objects"), enableImmutableCreate: true);
        internal AppDbContext Open() => new(new DbContextOptionsBuilder<AppDbContext>()
            .UseSqlite($"Data Source={Path.Combine(_dir.FullName, "catalog.db")};Pooling=False;Default Timeout=20",
                b => b.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite")).Options);

        internal static async Task<Fixture> StartAsync()
        {
            var f = new Fixture();
            try
            {
                await using var db = f.Open();
                string[] names = db.Database.GetMigrations().ToArray();
                Assert.EndsWith("_V8DurableUploadAdmission", names[^1]);
                await db.GetService<IMigrator>().MigrateAsync(names[^2]);
                var wrap = new V8OwnerPasswordWrap("password", new("argon2id", 600_000, 65_536, 4, 4, new byte[16]),
                    new("aes-256-gcm", new byte[12], new byte[32], new byte[16]));
                Assert.Equal(V8BootstrapResult.Created,
                    await new V8VolumeBootstrap(db).CreateAsync(f._deployment, Owner, f._volume, wrap));
                await db.Database.MigrateAsync();
                Assert.Equal(Owner, (await db.V8VolumeAuthorities.AsNoTracking().SingleAsync()).OwnerId);
                return f;
            }
            catch { f.Dispose(); throw; }
        }

        internal V8AdmissionPlan Plan(int[] lengths)
        {
            var file = new V8FileDekContext(_deployment, _volume, Guid.NewGuid(), 1);
            return new(file, Guid.NewGuid(), 0, lengths, [1, 7], V8FileDekRecords.Wrap(_key, _group, file));
        }

        internal async Task<V8AdmissionResult> Run(Func<V8DurableUploadAdmission, Task<V8AdmissionResult>> action,
            V8AdmissionLimits limits, Clock clock)
        {
            await using var db = Open();
            return await action(new(db, limits, clock, TimeSpan.FromSeconds(30)));
        }

        public void Dispose()
        {
            CryptographicOperations.ZeroMemory(_group);
            CryptographicOperations.ZeroMemory(_key);
            _dir.Delete(recursive: true);
        }
    }
}
