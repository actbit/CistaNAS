using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Tests;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.StorageTests;

public sealed class V8OwnerVolumeListingTests
{
    [SkippableFact]
    public async Task PostgreSqlUsesStableOwnerOnlyCursorAfterRetirement()
    {
        var fixture = new PostgresContainerFixture();
        try
        {
            await fixture.InitializeAsync();
            Skip.IfNot(fixture.Available, fixture.LastError);
            var options = new DbContextOptionsBuilder<AppDbContext>()
                .UseNpgsql(await fixture.CreateTestDatabaseAsync(),
                    o => o.MigrationsAssembly("CistaNAS.Web.Migrations.PostgreSql")).Options;
            await using var db = new AppDbContext(options);
            await db.Database.MigrateAsync();
            var bootstrap = new V8VolumeBootstrap(db);
            var authority = new V8VolumeAuthorityStore(db);
            Guid deployment = Guid.NewGuid();
            Guid low = Guid.Parse("00700000-0000-0000-0000-000000000000");
            Guid middle = Guid.Parse("80700000-0000-0000-0000-000000000000");
            Guid high = Guid.Parse("ff700000-0000-0000-0000-000000000000");
            const string owner = "stable-owner";
            V8OwnerPasswordWrap wrap = new("password",
                new("argon2id", 600_000, 65_536, 4, 4, new byte[16]),
                new("aes-256-gcm", new byte[12], new byte[32], new byte[16]));
            foreach (var id in new[] { high, low, middle })
                Assert.Equal(V8BootstrapResult.Created, await bootstrap.CreateAsync(deployment, owner, id, wrap));
            Assert.Equal(V8BootstrapResult.Created,
                await bootstrap.CreateAsync(deployment, "another-owner", Guid.NewGuid(), wrap));
            Assert.Equal(V8BootstrapResult.Created,
                await bootstrap.CreateAsync(Guid.NewGuid(), owner, Guid.NewGuid(), wrap));

            var first = await bootstrap.ListOwnAsync(deployment, owner, after: null, limit: 1);
            Assert.Equal(low, Assert.Single(first.VolumeIds));
            Assert.Equal((Guid?)low, first.NextAfter);
            Assert.True(await authority.RetireAsync(deployment, low, owner, 1));
            var second = await bootstrap.ListOwnAsync(deployment, owner, first.NextAfter, limit: 1);
            Assert.Equal(middle, Assert.Single(second.VolumeIds));
            Assert.Equal((Guid?)middle, second.NextAfter);
            var third = await bootstrap.ListOwnAsync(deployment, owner, second.NextAfter, limit: 1);
            Assert.Equal(high, Assert.Single(third.VolumeIds));
            Assert.Null(third.NextAfter);
            var refreshed = await bootstrap.ListOwnAsync(deployment, owner, after: null, limit: 64);
            Assert.Equal(new[] { middle, high }, refreshed.VolumeIds);
        }
        finally { await fixture.DisposeAsync(); }
    }
}
