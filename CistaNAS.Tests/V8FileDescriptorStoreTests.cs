using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Tests;

public sealed class V8FileDescriptorStoreTests
{
    private const string Owner = "stable-owner";

    [Fact]
    public async Task OwnerBoundCompareAndSwapAndExactReplay()
    {
        await using var sql = new SqliteConnection("Data Source=:memory:");
        await sql.OpenAsync();
        var options = new DbContextOptionsBuilder<AppDbContext>().UseSqlite(sql,
            b => b.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite")).Options;
        await using var db = new AppDbContext(options);
        await db.Database.MigrateAsync();
        var scope = await Bootstrap(db);
        var store = new V8FileDescriptorStore(db);
        var dek = Dek(scope);
        Assert.Null(await store.ReadMetadataOnlyOwnAsync(scope, Owner));
        Assert.Equal(V8DescriptorWriteResult.Denied, await store.WriteOwnAsync(scope, "other-owner", 0, [1], dek));
        Assert.Equal(V8DescriptorWriteResult.Invalid, await store.WriteOwnAsync(scope, Owner, 0, [1], Dek(scope with { FileId = Guid.NewGuid() })));
        Assert.Equal(V8DescriptorWriteResult.Invalid, await store.WriteOwnAsync(scope, Owner, 0, new byte[65_537], dek));
        Assert.Equal(V8DescriptorWriteResult.Conflict, await store.WriteOwnAsync(scope, Owner, 4, [1], dek));
        Assert.Equal(V8DescriptorWriteResult.Written, await store.WriteOwnAsync(scope, Owner, 0, [1], dek));
        Assert.Equal(V8DescriptorWriteResult.AlreadyWritten, await store.WriteOwnAsync(scope, Owner, 0, [1], dek));
        Assert.Equal(V8DescriptorWriteResult.Conflict, await store.WriteOwnAsync(scope, Owner, 0, [2], dek));
        Assert.Null(await store.ReadMetadataOnlyOwnAsync(scope, "other-owner"));
        Assert.Null(await store.ReadMetadataOnlyOwnAsync(scope with { DeploymentId = Guid.NewGuid() }, Owner));

        var newer = Dek(scope);
        Assert.Equal(V8DescriptorWriteResult.Written, await store.WriteOwnAsync(scope, Owner, 1, [2], newer));
        var actual = Assert.IsType<V8FileDescriptor>(await store.ReadMetadataOnlyOwnAsync(scope, Owner));
        Assert.Equal(2, actual.Generation);
        Assert.Equal(new byte[] { 2 }, actual.EncryptedMetadata);
        Assert.Equal(newer.EncodedEnvelope, actual.Dek.EncodedEnvelope);
        Assert.Equal(2L, (await db.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
        Assert.Null(await store.ReadCommittedOwnAsync(scope, Owner, 2)); // Metadata-only is not file content, even at current generation.


        // Failure after the tentative descriptor update must roll the descriptor back.
        await db.V8VolumeAuthorities.ExecuteUpdateAsync(v => v.SetProperty(r => r.CatalogRevision, long.MaxValue));
        Assert.Equal(V8DescriptorWriteResult.Conflict, await store.WriteOwnAsync(scope, Owner, 2, [3], dek));
        var unchanged = (await store.ReadMetadataOnlyOwnAsync(scope, Owner))!;
        Assert.Equal(actual.Generation, unchanged.Generation);
        Assert.Equal(actual.EncryptedMetadata, unchanged.EncryptedMetadata);
        Assert.Equal(actual.Dek.EncodedEnvelope, unchanged.Dek.EncodedEnvelope);

        var authority = new V8VolumeAuthorityStore(db);
        Assert.True(await authority.AdvanceEpochAsync(scope.DeploymentId, scope.VolumeId, Owner, 1));
        Assert.Null(await store.ReadMetadataOnlyOwnAsync(scope, Owner));
        Assert.Equal(V8DescriptorWriteResult.Conflict, await store.WriteOwnAsync(scope, Owner, 2, [3], dek));
        var latest = scope with { KeyEpoch = 2 };
        Assert.Null(await store.ReadMetadataOnlyOwnAsync(latest, Owner));
        Assert.True(await authority.RetireAsync(scope.DeploymentId, scope.VolumeId, Owner, 2));
        Assert.Equal(V8DescriptorWriteResult.Denied, await store.WriteOwnAsync(latest, Owner, 2, [3], Dek(latest)));
    }

    [Fact]
    public async Task ConcurrentWritersOnlyCommitOneCompleteGeneration()
    {
        string path = Path.Combine(Path.GetTempPath(), $"v8-descriptor-{Guid.NewGuid():N}.db");
        var options = new DbContextOptionsBuilder<AppDbContext>().UseSqlite($"Data Source={path};Pooling=False").Options;
        try
        {
            await using var db = new AppDbContext(options);
            await db.Database.EnsureCreatedAsync();
            var scope = await Bootstrap(db);
            var store = new V8FileDescriptorStore(db);
            Assert.Equal(V8DescriptorWriteResult.Written, await store.WriteOwnAsync(scope, Owner, 0, [1], Dek(scope)));
            byte[] left = [2], right = [3];
            var a = Dek(scope);
            var b = Dek(scope);
            async Task<V8DescriptorWriteResult> Write(byte[] metadata, V8FileDekRecord dek)
            {
                await using var writer = new AppDbContext(options);
                return await new V8FileDescriptorStore(writer).WriteOwnAsync(scope, Owner, 1, metadata, dek);
            }
            var results = await Task.WhenAll(Task.Run(() => Write(left, a)), Task.Run(() => Write(right, b)));
            Assert.Single(results, x => x == V8DescriptorWriteResult.Written);
            Assert.Single(results, x => x == V8DescriptorWriteResult.Conflict);
            var result = (await store.ReadMetadataOnlyOwnAsync(scope, Owner))!;
            Assert.Equal(2, result.Generation);
            var firstWon = results[0] == V8DescriptorWriteResult.Written;
            Assert.Equal(firstWon ? left : right, result.EncryptedMetadata);
            Assert.Equal((firstWon ? a : b).EncodedEnvelope, result.Dek.EncodedEnvelope);
            Assert.Equal(2L, (await db.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
        }
        finally { File.Delete(path); }
    }

    private static V8FileDekRecord Dek(V8FileDekContext scope)
        => V8FileDekRecords.Wrap(new byte[32], new byte[32], scope);

    private static async Task<V8FileDekContext> Bootstrap(AppDbContext db)
    {
        var scope = new V8FileDekContext(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1);
        var wrap = new V8OwnerPasswordWrap("password", new("argon2id", 600_000, 65_536, 4, 4, new byte[16]),
            new("aes-256-gcm", new byte[12], new byte[32], new byte[16]));
        Assert.Equal(V8BootstrapResult.Created,
            await new V8VolumeBootstrap(db).CreateAsync(scope.DeploymentId, Owner, scope.VolumeId, wrap));
        return scope;
    }
}
