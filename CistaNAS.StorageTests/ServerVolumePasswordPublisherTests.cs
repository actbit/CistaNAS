using System.Data.Common;
using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto;
using CistaNAS.Web.Volume;
using CistaNAS.Web.Identity;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using Npgsql;

namespace CistaNAS.StorageTests;

public sealed class ServerVolumePasswordPublisherTests
{
    [Fact]
    public Task PublicationRejectsStaleOrIncompleteInputAndRollsBackIdentityAndAllRows()
        => VerifyPublicationAsync(null);

    [Fact]
    public async Task PostgreSqlCurrentSchemaAndAtomicPublication()
    {
        string? connection = Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_PG");
        if (connection is null) return; // explicitly required by the disposable container CI step
        var source = new NpgsqlConnectionStringBuilder(connection);
        Assert.Equal("127.0.0.1", source.Host);
        Assert.Equal("fixture", source.Username);
        Assert.Equal("backup_src", source.Database);
        source.Pooling = false;
        string database = "wrap_fixture_" + Guid.NewGuid().ToString("N");
        var admin = new NpgsqlConnectionStringBuilder(source.ConnectionString) { Database = "postgres" };
        await using var control = new NpgsqlConnection(admin.ConnectionString);
        await control.OpenAsync();
        // Only this generated, disposable fixture DB is created/dropped.
        await using (var create = new NpgsqlCommand($"CREATE DATABASE {database}", control))
            await create.ExecuteNonQueryAsync();
        try
        {
            source.Database = database;
            await VerifyPublicationAsync(source.ConnectionString);
            Console.WriteLine("CANONICAL_WRAP_PG_CURRENT_SCHEMA_ATOMIC_PUBLICATION");
        }
        finally
        {
            await using var drop = new NpgsqlCommand($"DROP DATABASE {database}", control);
            await drop.ExecuteNonQueryAsync();
        }
    }

    private static async Task VerifyPublicationAsync(string? postgres)
    {
        var root = Directory.CreateTempSubdirectory("cista-wrap-publish-");
        try
        {
            byte[][] keys = [RandomNumberGenerator.GetBytes(32), RandomNumberGenerator.GetBytes(32)];
            const string username = "wrap-fixture";
            var fixtureKdf = KdfSpec.LegacyPbkdf2(1000);
            const string oldPassword = "Fixture-only-old9!";
            const string newPassword = "Fixture-only-new9!";
            var failure = new RejectCommit();
            var services = new ServiceCollection().AddLogging();
            services.AddDbContext<AppDbContext>(db =>
            {
                if (postgres is null)
                    db.UseSqlite($"Data Source={Path.Combine(root.FullName, "atomic.db")};Pooling=False",
                        cfg => cfg.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite"));
                else
                    db.UseNpgsql(postgres, cfg => cfg.MigrationsAssembly("CistaNAS.Web.Migrations.PostgreSql"));
                db.AddInterceptors(failure);
            });
            services.AddIdentityCore<ApplicationUser>().AddEntityFrameworkStores<AppDbContext>();
            await using var container = services.BuildServiceProvider();
            var publisher = new ServerVolumePasswordPublisher(container.GetRequiredService<IServiceScopeFactory>());

            string id, stamp;
            Guid[] volumeIds;
            ServerVolumePasswordPublisher.Replacement[] replacements;
            await using (var setup = container.CreateAsyncScope())
            {
                var db = setup.ServiceProvider.GetRequiredService<AppDbContext>();
                var migrator = db.GetService<IMigrator>();
                // Upgrade the actual last merged V8 schema, rather than testing only
                // a fresh database. Both new additive migrations must coexist.
                await migrator.MigrateAsync(postgres is null ? "20261224123000_V8AdmissionOnlyCredit" : "20261224123001_V8AdmissionOnlyCredit");
                await db.Database.MigrateAsync();
                Assert.False(db.Database.HasPendingModelChanges());
                var applied = await db.Database.GetAppliedMigrationsAsync();
                Assert.Contains(postgres is null ? "20261225043000_BindCanonicalServerVolumeLifecycle" : "20261225043001_BindCanonicalServerVolumeLifecycle", applied);
                Assert.Contains(postgres is null ? "20261225052000_TrackCanonicalDatabaseWriterAdmission" : "20261225052001_TrackCanonicalDatabaseWriterAdmission", applied);
                Assert.Contains(postgres is null ? "20261225040100_StoreServerVolumePasswordWraps" : "20261225040101_StoreServerVolumePasswordWraps", applied);
                Assert.Contains(postgres is null ? "20261225040200_TrackServerVolumePasswordWrapImports" : "20261225040201_TrackServerVolumePasswordWrapImports", applied);
                var identity = setup.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
                var user = new ApplicationUser { UserName = username };
                Assert.True((await identity.CreateAsync(user, oldPassword)).Succeeded);
                id = user.Id;
                stamp = user.SecurityStamp ?? throw new InvalidOperationException("No security stamp.");
                var rows = keys.Select(key =>
                {
                    var header = new VolumeHeader { Encrypted = true, EncryptionMode = "server" };
                    header.AddUserWrap(username, oldPassword, key, fixtureKdf);
                    return new ServerVolumePasswordWrapRecord
                    {
                        AccountId = id, VolumeId = Guid.NewGuid(), Version = Guid.NewGuid(),
                        EncodedWrap = JsonSerializer.SerializeToUtf8Bytes(header.UserKeys[username]),
                    };
                }).ToArray();
                db.AddRange(rows);
                await db.SaveChangesAsync();
                Assert.Throws<InvalidDataException>(() => ServerVolumePasswordWrapPreparation.Prepare(
                    rows[0], "wrong-account", username, oldPassword, newPassword, fixtureKdf));
                replacements = rows.Select(row => ServerVolumePasswordWrapPreparation.Prepare(
                    row, id, username, oldPassword, newPassword, fixtureKdf)).ToArray();
                volumeIds = rows.Select(row => row.VolumeId).ToArray();
            }

            Assert.Equal(ServerVolumePasswordPublisher.Outcome.StaleSnapshot,
                await publisher.PublishAsync(id, stamp, oldPassword, newPassword, replacements, default));
            await using (var import = container.CreateAsyncScope())
            {
                var db = import.ServiceProvider.GetRequiredService<AppDbContext>();
                db.AddRange(volumeIds.Select((volumeId, index) => new ServerVolumePasswordWrapImportMarker
                {
                    VolumeId = volumeId, VolumeName = "fixture-" + index, OwnerAccountId = id,
                    LifecycleState = ServerVolumePasswordWrapImportMarker.Active, Revision = Guid.NewGuid()
                }));
                await db.SaveChangesAsync();
            }

            var outdated = replacements.ToArray();
            outdated[0] = outdated[0] with { ExpectedVersion = Guid.NewGuid() };
            Assert.Equal(ServerVolumePasswordPublisher.Outcome.StaleSnapshot,
                await publisher.PublishAsync(id, stamp, oldPassword, newPassword, outdated, default));
            Assert.Equal(ServerVolumePasswordPublisher.Outcome.StaleSnapshot,
                await publisher.PublishAsync(id, stamp, oldPassword, newPassword, replacements[..1], default));
            Assert.Equal(ServerVolumePasswordPublisher.Outcome.StaleSnapshot,
                await publisher.PublishAsync(id, stamp, oldPassword, newPassword, [], default));
            Assert.Equal(ServerVolumePasswordPublisher.Outcome.CredentialsRejected,
                await publisher.PublishAsync(id, stamp, "wrong-fixture9!", newPassword, replacements, default));

            failure.Armed = true;
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                publisher.PublishAsync(id, stamp, oldPassword, newPassword, replacements, default));
            failure.Armed = false;
            await VerifyAsync(newPassword, oldPassword);
            Assert.Equal(ServerVolumePasswordPublisher.Outcome.Committed,
                await publisher.PublishAsync(id, stamp, oldPassword, newPassword, replacements, default));
            await VerifyAsync(oldPassword, newPassword);

            async Task VerifyAsync(string notAccepted, string accepted)
            {
                await using var scope = container.CreateAsyncScope();
                var identity = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
                var user = await identity.FindByIdAsync(id) ?? throw new InvalidOperationException("No user.");
                Assert.True(await identity.CheckPasswordAsync(user, accepted));
                Assert.False(await identity.CheckPasswordAsync(user, notAccepted));
                var rows = await scope.ServiceProvider.GetRequiredService<AppDbContext>()
                    .Set<ServerVolumePasswordWrapRecord>().AsNoTracking().Where(r => r.AccountId == id).ToListAsync();
                Assert.Equal(volumeIds.Length, rows.Count);
                for (int i = 0; i < volumeIds.Length; i++)
                {
                    var row = Assert.Single(rows, candidate => candidate.VolumeId == volumeIds[i]);
                    var header = ServerVolumePasswordWrapPreparation.ReadCurrent(row.EncodedWrap, username);
                    Assert.Null(header.UnwrapMasterKey(username, notAccepted));
                    byte[]? key = header.UnwrapMasterKey(username, accepted);
                    try { Assert.Equal(keys[i], key); }
                    finally { if (key is not null) CryptographicOperations.ZeroMemory(key); }
                }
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
