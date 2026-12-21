using System.Data.Common;
using CistaNAS.Web.Identity;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace CistaNAS.StorageTests;

public sealed class ServerVolumePasswordPublisherTests
{
    [Fact]
    public async Task PublicationRejectsStaleOrIncompleteInputAndRollsBackIdentityAndAllRows()
    {
        var root = Directory.CreateTempSubdirectory("cista-wrap-publish-");
        try
        {
            const string oldPassword = "Fixture-only-old9!";
            const string newPassword = "Fixture-only-new9!";
            var failure = new RejectCommit();
            var services = new ServiceCollection().AddLogging();
            services.AddDbContext<AppDbContext>(db => db.UseSqlite(
                $"Data Source={Path.Combine(root.FullName, "atomic.db")};Pooling=False",
                cfg => cfg.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite")).AddInterceptors(failure));
            services.AddIdentityCore<ApplicationUser>().AddEntityFrameworkStores<AppDbContext>();
            await using var container = services.BuildServiceProvider();
            var publisher = new ServerVolumePasswordPublisher(container.GetRequiredService<IServiceScopeFactory>());

            string id, stamp;
            ServerVolumePasswordPublisher.Replacement[] replacements;
            await using (var setup = container.CreateAsyncScope())
            {
                var db = setup.ServiceProvider.GetRequiredService<AppDbContext>();
                await db.Database.MigrateAsync();
                var identity = setup.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
                var user = new ApplicationUser { UserName = "wrap-fixture" };
                Assert.True((await identity.CreateAsync(user, oldPassword)).Succeeded);
                id = user.Id;
                stamp = user.SecurityStamp ?? throw new InvalidOperationException("No security stamp.");
                var rows = Enumerable.Range(0, 2).Select(i => new ServerVolumePasswordWrapRecord
                {
                    AccountId = id, VolumeId = Guid.NewGuid(), Version = Guid.NewGuid(), EncodedWrap = [11, (byte)i],
                }).ToArray();
                db.AddRange(rows);
                await db.SaveChangesAsync();
                replacements = rows.Select(row => new ServerVolumePasswordPublisher.Replacement(
                    row.VolumeId, row.Version, [22, row.EncodedWrap[1]])).ToArray();
            }

            var outdated = replacements.ToArray();
            outdated[0] = outdated[0] with { ExpectedVersion = Guid.NewGuid() };
            Assert.Equal(ServerVolumePasswordPublisher.Outcome.StaleSnapshot,
                await publisher.PublishAsync(id, stamp, oldPassword, newPassword, outdated, default));
            Assert.Equal(ServerVolumePasswordPublisher.Outcome.StaleSnapshot,
                await publisher.PublishAsync(id, stamp, oldPassword, newPassword, replacements[..1], default));
            Assert.Equal(ServerVolumePasswordPublisher.Outcome.CredentialsRejected,
                await publisher.PublishAsync(id, stamp, "wrong-fixture9!", newPassword, replacements, default));

            failure.Armed = true;
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                publisher.PublishAsync(id, stamp, oldPassword, newPassword, replacements, default));
            failure.Armed = false;
            await VerifyAsync(newPassword, oldPassword, 11);
            Assert.Equal(ServerVolumePasswordPublisher.Outcome.Committed,
                await publisher.PublishAsync(id, stamp, oldPassword, newPassword, replacements, default));
            await VerifyAsync(oldPassword, newPassword, 22);

            async Task VerifyAsync(string notAccepted, string accepted, byte prefix)
            {
                await using var scope = container.CreateAsyncScope();
                var identity = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
                var user = await identity.FindByIdAsync(id) ?? throw new InvalidOperationException("No user.");
                Assert.True(await identity.CheckPasswordAsync(user, accepted));
                Assert.False(await identity.CheckPasswordAsync(user, notAccepted));
                var values = (await scope.ServiceProvider.GetRequiredService<AppDbContext>()
                    .Set<ServerVolumePasswordWrapRecord>().AsNoTracking().Where(r => r.AccountId == id).ToListAsync())
                    .Select(r => r.EncodedWrap).OrderBy(value => value[1]).ToArray();
                Assert.Equal(2, values.Length);
                Assert.Equal(new byte[] { prefix, 0 }, values[0]);
                Assert.Equal(new byte[] { prefix, 1 }, values[1]);
            }
        }
        finally { root.Delete(recursive: true); }
    }

    private sealed class RejectCommit : DbTransactionInterceptor
    {
        public bool Armed { get; set; }

        public override ValueTask<InterceptionResult> TransactionCommittingAsync(
            DbTransaction transaction, TransactionEventData eventData, InterceptionResult result,
            CancellationToken cancellationToken = default)
            => Armed
                ? ValueTask.FromException<InterceptionResult>(new InvalidOperationException("Synthetic commit boundary failure."))
                : new(result);
    }
}
