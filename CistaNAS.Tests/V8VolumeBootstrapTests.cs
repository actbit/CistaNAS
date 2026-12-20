using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using System.Security.Cryptography;

namespace CistaNAS.Tests;

public sealed class V8VolumeBootstrapTests
{
    private const string Owner = "stable-owner";
    private const string Other = "other-owner";
    private static V8OwnerPasswordWrap Wrap(int value = 0) => new("password",
        new("argon2id", 600_000, 65_536, 4, 4, new byte[16]),
        new("aes-256-gcm", new byte[12], Enumerable.Repeat((byte)value, 32).ToArray(), new byte[16]));

    [Fact]
    public async Task ClientCreatesOwnerWrapAndLaterAuthenticatesTheSameGroupKeyFromADifferentDbContext()
    {
        await using var sql = new SqliteConnection("Data Source=:memory:");
        await sql.OpenAsync();
        var options = new DbContextOptionsBuilder<AppDbContext>().UseSqlite(sql,
            b => b.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite")).Options;
        await using var creator = new AppDbContext(options);
        await creator.Database.MigrateAsync();
        Guid deployment = Guid.NewGuid(), volume = Guid.NewGuid();
        var scope = new V8OwnerBootstrapScope(deployment, volume, Owner, 8, 1);
        byte[] password = "test-only-owner-volume-password"u8.ToArray();
        using var local = V8OwnerPasswordBootstrap.Create(scope, password);
        try
        {
            var bootstrap = new V8VolumeBootstrap(creator);
            Assert.Equal(V8BootstrapResult.Created, await bootstrap.CreateAsync(deployment, Owner, volume, local.PasswordWrap));
            await using var fresh = new AppDbContext(options);
            var reader = new V8VolumeBootstrap(fresh);
            var persisted = await reader.ReadOwnAsync(deployment, Owner, volume);
            Assert.NotNull(persisted);
            using var unlocked = V8OwnerPasswordBootstrap.Open(scope, persisted, password);
            Assert.True(CryptographicOperations.FixedTimeEquals(local.GroupKey.Borrow(), unlocked.Borrow()));
            Assert.ThrowsAny<CryptographicException>(() => V8OwnerPasswordBootstrap.Open(scope with { VolumeId = Guid.NewGuid() }, persisted, password));
            Assert.Null(await reader.ReadOwnAsync(deployment, Other, volume));
        }
        finally { CryptographicOperations.ZeroMemory(password); }
    }

    [Fact]
    public async Task PersistsEmptyV8AndOnlyReturnsOwnerWrapToItsLiveOwner()
    {
        await using var sql = new SqliteConnection("Data Source=:memory:");
        await sql.OpenAsync();
        var options = new DbContextOptionsBuilder<AppDbContext>().UseSqlite(sql,
            b => b.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite")).Options;
        await using var db = new AppDbContext(options);
        await db.GetService<IMigrator>().MigrateAsync("20261220163850_V8VolumeAuthority");
        Guid oldDeployment = Guid.NewGuid(), sparse = Guid.NewGuid();
        await db.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT INTO "V8VolumeAuthorities" ("DeploymentId", "VolumeId", "OwnerId", "KeyEpoch", "IsRetired")
            VALUES ({oldDeployment}, {sparse}, {Owner}, 1, 0)
            """);
        await db.Database.MigrateAsync();
        Guid deployment = Guid.NewGuid(), volume = Guid.NewGuid();
        var service = new V8VolumeBootstrap(db);
        Assert.Equal(V8BootstrapResult.Invalid, await service.CreateAsync(deployment, Owner, volume, Wrap() with { WrapType = "ecdh" }));
        Assert.Equal(V8BootstrapResult.Invalid, await service.CreateAsync(deployment, Owner, volume,
            Wrap() with { Kdf = Wrap().Kdf with { TimeCost = 1000 } }));
        Assert.Equal(V8BootstrapResult.Invalid, await service.CreateAsync(deployment, Owner, volume,
            Wrap() with { Kdf = Wrap().Kdf with { MemoryKiB = 32_768 } }));
        Assert.Empty(await db.V8VolumeAuthorities.Where(v => v.DeploymentId == deployment).ToListAsync());
        Assert.Equal(V8BootstrapResult.Created, await service.CreateAsync(deployment, Owner, volume, Wrap()));
        await using var fresh = new AppDbContext(options);
        var row = Assert.Single(await fresh.V8VolumeAuthorities.Where(v => v.DeploymentId == deployment).ToListAsync());
        Assert.Equal((deployment, volume, Owner), (row.DeploymentId, row.VolumeId, row.OwnerId));
        Assert.Equal(8, row.ProtocolVersion);
        Assert.Equal(1, row.KeyEpoch);
        Assert.Equal(0L, row.CatalogRevision);
        Assert.False(row.IsRetired);
        var reader = new V8VolumeBootstrap(fresh);
        Assert.Equal(Wrap().WrappedMasterKey.Ciphertext,
            (await reader.ReadOwnAsync(deployment, Owner, volume))!.WrappedMasterKey.Ciphertext);
        Assert.Null(await reader.ReadOwnAsync(deployment, Other, volume));
        Assert.Null(await reader.ReadOwnAsync(Guid.NewGuid(), Owner, volume));
        Assert.Equal(V8BootstrapResult.Conflict, await reader.CreateAsync(deployment, Other, volume, Wrap()));
        Assert.Equal(V8BootstrapResult.Conflict, await reader.CreateAsync(deployment, Owner, volume, Wrap(9)));
        var authority = new V8VolumeAuthorityStore(db);
        Assert.True(await authority.AdvanceEpochAsync(deployment, volume, Owner, 1));
        Assert.Equal(V8BootstrapResult.AlreadyCreated, await reader.CreateAsync(deployment, Owner, volume, Wrap()));
        Assert.Null(await reader.ReadOwnAsync(deployment, Owner, volume));
        Assert.True(await authority.RetireAsync(deployment, volume, Owner, 2));
        Assert.Null(await reader.ReadOwnAsync(deployment, Owner, volume));
        Assert.Equal(V8BootstrapResult.Conflict, await reader.CreateAsync(deployment, Owner, volume, Wrap()));

        Assert.Null(await reader.ReadOwnAsync(oldDeployment, Owner, sparse));
        Assert.Equal(V8BootstrapResult.Conflict, await reader.CreateAsync(oldDeployment, Owner, sparse, Wrap()));
    }

    [Fact]
    public async Task ConcurrentIdenticalBootstrapInsertsExactlyOneCompleteRow()
    {
        string path = Path.Combine(Path.GetTempPath(), "v8-bootstrap-" + Guid.NewGuid().ToString("N") + ".sqlite");
        var options = new DbContextOptionsBuilder<AppDbContext>().UseSqlite($"Data Source={path};Pooling=False").Options;
        try
        {
            await using var db = new AppDbContext(options);
            await db.Database.EnsureCreatedAsync();
            Guid deployment = Guid.NewGuid(), volume = Guid.NewGuid();
            async Task<V8BootstrapResult> Write()
            {
                await using var writer = new AppDbContext(options);
                return await new V8VolumeBootstrap(writer).CreateAsync(deployment, Owner, volume, Wrap());
            }
            var results = await Task.WhenAll(Task.Run(Write), Task.Run(Write));
            Assert.Single(results, x => x == V8BootstrapResult.Created);
            Assert.Single(results, x => x == V8BootstrapResult.AlreadyCreated);
            Assert.NotNull(Assert.Single(await db.V8VolumeAuthorities.ToListAsync()).OwnerPasswordWrappedGroupKey);
        }
        finally { File.Delete(path); }
    }
}
