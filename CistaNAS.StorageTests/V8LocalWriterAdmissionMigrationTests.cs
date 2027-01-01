using System.Data.Common;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Npgsql;
using Xunit;

namespace CistaNAS.StorageTests;

public sealed class V8LocalWriterAdmissionMigrationTests
{
    [Fact]
    public async Task SqliteEmptyUpgradeAndDurableClaimDowngradeGuard()
    {
        var root = Directory.CreateTempSubdirectory("v8-writer-migration-fixture-");
        try
        {
            var options = new DbContextOptionsBuilder<AppDbContext>().UseSqlite(
                $"Data Source={Path.Combine(root.FullName, "test.db")};Pooling=False",
                b => b.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite")).Options;
            await VerifyAsync(options, pg: false);
        }
        finally { root.Delete(recursive: true); }
    }

    [Fact]
    public async Task SqliteEmptySlotHistoryRoundtripPreservesExactOldLogicalSchema()
    {
        var root = Directory.CreateTempSubdirectory("v8-slot-history-exact-projection-");
        try
        {
            string path = Path.Combine(root.FullName, "projection.db");
            var options = new DbContextOptionsBuilder<AppDbContext>().UseSqlite(
                $"Data Source={path};Pooling=False",
                b => b.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite")).Options;
            await using var db = new AppDbContext(options);
            var migrator = db.GetService<IMigrator>();
            const string old = "20261228220800_V8ExpandedInitialOverlayCandidates";
            const string next = "20270102031000_V8ReceiverSlotPolicyHistory";
            // A true old-schema database, not a schema already rebuilt by
            // the newest Down. Every physical table and row participates.
            await migrator.MigrateAsync(old);
            string prior = await V8LocalWriterAdmission.LogicalMixedRowsDigestForDatabaseAsync(path, CancellationToken.None);
            Assert.Equal(new[] { next }, await db.Database.GetPendingMigrationsAsync());
            await migrator.MigrateAsync(next);
            Assert.Empty(await db.Database.GetPendingMigrationsAsync());
            await migrator.MigrateAsync(old);
            Assert.Equal(new[] { next }, await db.Database.GetPendingMigrationsAsync());
            Assert.Equal(prior, await V8LocalWriterAdmission.LogicalMixedRowsDigestForDatabaseAsync(path, CancellationToken.None));
            Console.WriteLine("V8_RECEIVER_SLOT_HISTORY_SQLITE_EXACT_OLD_SCHEMA_ROUNDTRIP");
        }
        finally { root.Delete(recursive: true); }
    }

    [V8SequentialCommittedPostgreSqlFact]
    public async Task PostgreSqlEmptyUpgradeAndDurableClaimDowngradeGuard()
    {
        var fixture = new NpgsqlConnectionStringBuilder(Environment.GetEnvironmentVariable("CISTANAS_QA_SEQUENTIAL_PG"));
        Assert.Equal("127.0.0.1", fixture.Host);
        Assert.Equal("fixture", fixture.Username);
        Assert.Equal("sequential_store_fixture", fixture.Database);
        fixture.Pooling = false;
        string database = "v8_writer_migration_" + Guid.NewGuid().ToString("N");
        var admin = new NpgsqlConnectionStringBuilder(fixture.ConnectionString) { Database = "postgres" };
        await using var control = new NpgsqlConnection(admin.ConnectionString);
        await control.OpenAsync();
        // Only the generated disposable test database is ever created/dropped.
        await using (var create = new NpgsqlCommand($"CREATE DATABASE {database}", control))
            await create.ExecuteNonQueryAsync();
        try
        {
            fixture.Database = database;
            var options = new DbContextOptionsBuilder<AppDbContext>().UseNpgsql(fixture.ConnectionString,
                b => b.MigrationsAssembly("CistaNAS.Web.Migrations.PostgreSql")).Options;
            await VerifyAsync(options, pg: true);
        }
        finally
        {
            await using var drop = new NpgsqlCommand($"DROP DATABASE {database}", control);
            await drop.ExecuteNonQueryAsync();
        }
    }

    private static async Task VerifyAsync(DbContextOptions<AppDbContext> options, bool pg)
    {
        string prior = pg ? "20261226134148_V8InitialOverlayDrafts" : "20261226134127_V8InitialOverlayDrafts";
        string latest = pg ? "20261227044001_V8LocalWriterAdmission" : "20261227044000_V8LocalWriterAdmission";
        await using var db = new AppDbContext(options);
        await db.Database.MigrateAsync();
        Assert.Empty(await db.Database.GetPendingMigrationsAsync());
        var migrator = db.GetService<IMigrator>();
        await VerifyReceiverPolicyHistorySchemaAsync(db, migrator, pg);
        await migrator.MigrateAsync(prior);
        string proofMigration = pg ? "20261227140201_V8OwnerVolumeCreationProof" : "20261227140200_V8OwnerVolumeCreationProof";
        string historyMigration = pg ? "20261227230937_V8ExpandedDifferentialHistory" : "20261227230931_V8ExpandedDifferentialHistory";
        string terminalMigration = pg ? "20261228190001_V8NamedInitialAbandonment" : "20261228190000_V8NamedInitialAbandonment";
        string expandedOverlayMigration = pg ? "20261228220801_V8ExpandedInitialOverlayCandidates" : "20261228220800_V8ExpandedInitialOverlayCandidates";
        string slotHistoryMigration = pg ? "20270102031001_V8ReceiverSlotPolicyHistory" : "20270102031000_V8ReceiverSlotPolicyHistory";
        Assert.Equal(new[] { latest, proofMigration, historyMigration, terminalMigration, expandedOverlayMigration, slotHistoryMigration }, await db.Database.GetPendingMigrationsAsync());
        await migrator.MigrateAsync(latest);
        Assert.Equal(new[] { proofMigration, historyMigration, terminalMigration, expandedOverlayMigration, slotHistoryMigration }, await db.Database.GetPendingMigrationsAsync());
        Guid deployment = Guid.NewGuid(), writer = Guid.NewGuid(), revision = Guid.NewGuid();
        db.Set<V8LocalWriterAdmissionRecord>().Add(new()
        {
            DeploymentId = deployment, WriterId = writer, Revision = revision,
            StorageIdentitySha256 = new string('A', 64), VerifiedOwnerSetSha256 = new string('B', 64),
            VerifiedCutSha256 = new string('C', 64),
        });
        await db.SaveChangesAsync();
        var applied = (await db.Database.GetAppliedMigrationsAsync()).ToArray();
        await Assert.ThrowsAnyAsync<DbException>(() => migrator.MigrateAsync(prior));
        Assert.Equal(applied, await db.Database.GetAppliedMigrationsAsync());
        Assert.Equal(new[] { proofMigration, historyMigration, terminalMigration, expandedOverlayMigration, slotHistoryMigration }, await db.Database.GetPendingMigrationsAsync());
        await db.Database.MigrateAsync();
        Assert.Empty(await db.Database.GetPendingMigrationsAsync());
        var claim = await db.Set<V8LocalWriterAdmissionRecord>().AsNoTracking().SingleAsync();
        Assert.Equal(deployment, claim.DeploymentId);
        Assert.Equal(writer, claim.WriterId);
        Assert.Equal(revision, claim.Revision);
        Assert.Equal(new string('A', 64), claim.StorageIdentitySha256);
        Assert.Equal(new string('B', 64), claim.VerifiedOwnerSetSha256);
        Assert.Equal(new string('C', 64), claim.VerifiedCutSha256);
        Console.WriteLine($"V8_LOCAL_WRITER_MIGRATION_DOWNGRADE_GUARD {(pg ? "PG" : "SQLITE")}");
        // Separately prove the new table cannot be dropped with a durable proof,
        // without relying on the older writer guard to make this rollback fail.
        Guid volume = Guid.NewGuid();
        db.Set<V8OwnerVolumeCreationProofRecord>().Add(new() { DeploymentId = deployment, VolumeId = volume, Proof = [1] });
        await db.SaveChangesAsync();
        // First roll back the unrelated empty expanded history migration.
        // SQLite may commit individual migration steps before an older guard
        // refuses, so compare the exact proof schema across its own refusal.
        await migrator.MigrateAsync(proofMigration);
        Assert.Equal(new[] { historyMigration, terminalMigration, expandedOverlayMigration, slotHistoryMigration }, await db.Database.GetPendingMigrationsAsync());
        var withProof = (await db.Database.GetAppliedMigrationsAsync()).ToArray();
        await Assert.ThrowsAnyAsync<DbException>(() => migrator.MigrateAsync(latest));
        Assert.Equal(withProof, await db.Database.GetAppliedMigrationsAsync());
        Assert.Equal(new[] { historyMigration, terminalMigration, expandedOverlayMigration, slotHistoryMigration }, await db.Database.GetPendingMigrationsAsync());
        await db.Database.MigrateAsync();
        Assert.Empty(await db.Database.GetPendingMigrationsAsync());
        Assert.Equal(new byte[] { 1 }, (await db.Set<V8OwnerVolumeCreationProofRecord>().AsNoTracking().SingleAsync()).Proof);
        Console.WriteLine($"V8_SIGNED_VOLUME_MIGRATION_DOWNGRADE_GUARD {(pg ? "PG" : "SQLITE")}");
        // The old schema's actual 128-candidate draft and FK-bound candidate
        // must survive both a representable downgrade and an in-place upgrade.
        await migrator.MigrateAsync(terminalMigration);
        Guid overlayVolume = Guid.NewGuid(), file = Guid.NewGuid(), draft = Guid.NewGuid(),
            save = Guid.NewGuid(), candidate = Guid.NewGuid();
        const long gib = 1024L * 1024 * 1024;
        db.V8VolumeAuthorities.Add(new() { DeploymentId = deployment, VolumeId = overlayVolume,
            OwnerId = "fixture", KeyEpoch = 1 });
        db.Set<V8InitialOverlayDraftRecord>().Add(new()
        {
            DeploymentId = deployment, VolumeId = overlayVolume, FileId = file, DraftId = draft, SaveId = save,
            FormatVersion = 1, KeyEpoch = 1, MaxPlainLength = gib, MaxCandidates = 128,
            ReservedCiphertextBytes = V8InitialOverlayWriteLimits.Charge(gib, 128),
            OwnerId = "fixture", OwnerFingerprint = new string('A', 64), InitialAuthenticatedName = [1]
        });
        db.Set<V8InitialOverlayCandidateRecord>().Add(new()
        {
            DeploymentId = deployment, VolumeId = overlayVolume, FileId = file, DraftId = draft, SaveId = save,
            CandidateId = candidate, Ordinal = 0, CiphertextLength = 1048604, CiphertextSha256 = new byte[32]
        });
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();
        await db.Database.MigrateAsync();
        Assert.Equal(128, (await db.Set<V8InitialOverlayDraftRecord>().AsNoTracking().SingleAsync()).MaxCandidates);
        Assert.Equal(candidate, (await db.Set<V8InitialOverlayCandidateRecord>().AsNoTracking().SingleAsync()).CandidateId);
        await migrator.MigrateAsync(terminalMigration);
        Assert.Equal(candidate, (await db.Set<V8InitialOverlayCandidateRecord>().AsNoTracking().SingleAsync()).CandidateId);
        await db.Database.MigrateAsync();
        // Exact expanded budget is retained, never silently lowered by a
        // downgrade. Both schema and bound row must remain present on refusal.
        var drafts = db.Set<V8InitialOverlayDraftRecord>().Where(r => r.FileId == file);
        Assert.Equal(1, await drafts.ExecuteUpdateAsync(u => u.SetProperty(r => r.MaxCandidates, 2048)
            .SetProperty(r => r.ReservedCiphertextBytes, V8InitialOverlayWriteLimits.Charge(gib, 2048))));
        // SQLite can commit an unrelated empty migration rollback before the
        // expanded-overlay guard refuses. Isolate the guarded migration itself.
        await migrator.MigrateAsync(expandedOverlayMigration);
        Assert.Equal(new[] { slotHistoryMigration }, await db.Database.GetPendingMigrationsAsync());
        var withExpandedOverlay = (await db.Database.GetAppliedMigrationsAsync()).ToArray();
        await Assert.ThrowsAnyAsync<DbException>(() => migrator.MigrateAsync(terminalMigration));
        Assert.Equal(withExpandedOverlay, await db.Database.GetAppliedMigrationsAsync());
        var preserved = await drafts.AsNoTracking().SingleAsync();
        Assert.Equal(2048, preserved.MaxCandidates);
        Assert.Equal(V8InitialOverlayWriteLimits.Charge(gib, 2048), preserved.ReservedCiphertextBytes);
        Assert.Equal(candidate, (await db.Set<V8InitialOverlayCandidateRecord>().AsNoTracking().SingleAsync()).CandidateId);
        await Assert.ThrowsAnyAsync<DbException>(() => drafts.ExecuteUpdateAsync(u => u.SetProperty(r => r.MaxCandidates, 8193)));
        Assert.Equal(2048, (await drafts.AsNoTracking().SingleAsync()).MaxCandidates);
        Console.WriteLine($"V8_GIB_INITIAL_OVERLAY_MIGRATION {(pg ? "PG" : "SQLITE")} OLD_CANDIDATE_PRESERVED EXPANDED_2048_DOWNGRADE_REFUSED HARD_8193_REFUSED");
    }

    // Schema-only qualification in the existing isolated disposable fixture.
    // Opaque synthetic bytes deliberately do not claim signature or restore qualification.
    private static async Task VerifyReceiverPolicyHistorySchemaAsync(AppDbContext db, IMigrator migrator, bool pg)
    {
        string old = pg ? "20261228220801_V8ExpandedInitialOverlayCandidates" : "20261228220800_V8ExpandedInitialOverlayCandidates";
        string next = pg ? "20270102031001_V8ReceiverSlotPolicyHistory" : "20270102031000_V8ReceiverSlotPolicyHistory";
        Guid slot = Guid.NewGuid(), volume = Guid.NewGuid(), revokedVolume = Guid.NewGuid(), deployment = Guid.NewGuid();
        byte[] signature = [7, 8, 9], publicKey = [2, 3, 4], envelope = [11, 12, 13], salt = [6, 5];
        db.Add(new V8VolumeSlotRecord { SlotId = slot, DeploymentId = deployment, RecipientId = "schema-fixture",
            PolicyGeneration = 1, PolicySignature = signature, DerivationVersion = 1, Salt = salt, PublicKey = publicKey,
            PublicKeyFingerprint = new string('A', 64), MaxVolumes = 2, VolumeCount = 1,
            AllowedOwners = [new() { SlotId = slot, OwnerId = "schema-owner", SigningFingerprint = new string('B', 64), EntrySignature = [1, 2] }],
            Volumes = [new() { SlotId = slot, VolumeId = volume, OwnerId = "schema-owner", Epoch = 1, SignedEnvelope = envelope },
                new() { SlotId = slot, VolumeId = revokedVolume, OwnerId = "schema-owner", Epoch = 1, IsRevoked = true }] });
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();
        // Empty history and null legacy bindings can be represented by the old schema.
        await migrator.MigrateAsync(old);
        Assert.Equal(new[] { next }, await db.Database.GetPendingMigrationsAsync());
        await migrator.MigrateAsync(next);
        Assert.Empty(await db.Database.GetPendingMigrationsAsync());
        var copy = await db.V8VolumeSlots.AsNoTracking().Include(x => x.Volumes).Include(x => x.AllowedOwners).SingleAsync(x => x.SlotId == slot);
        Assert.Equal(deployment, copy.DeploymentId); Assert.Equal(signature, copy.PolicySignature);
        Assert.Equal(publicKey, copy.PublicKey); Assert.Equal(salt, copy.Salt); Assert.Equal(1, copy.PolicyGeneration);
        Assert.Equal(2, copy.MaxVolumes); Assert.Equal(1, copy.VolumeCount);
        Assert.Equal(new byte[] { 1, 2 }, Assert.Single(copy.AllowedOwners).EntrySignature);
        Assert.Equal(2, copy.Volumes.Count); Assert.All(copy.Volumes, x => Assert.Null(x.PolicyGeneration));
        Assert.Equal(envelope, copy.Volumes.Single(v => v.VolumeId == volume).SignedEnvelope);
        Assert.True(copy.Volumes.Single(v => v.VolumeId == revokedVolume).IsRevoked);
        Assert.Null(copy.Volumes.Single(v => v.VolumeId == revokedVolume).SignedEnvelope);
        var history = db.Set<V8SlotPolicyHistoryRecord>();
        Assert.Empty(await history.AsNoTracking().ToArrayAsync());
        db.Add(new V8SlotPolicyHistoryRecord { SlotId = slot, PolicyGeneration = 1, PolicySha256 = new byte[32], Registration = [1, 2, 3] });
        await db.SaveChangesAsync(); db.ChangeTracker.Clear();
        var applied = (await db.Database.GetAppliedMigrationsAsync()).ToArray();
        await Assert.ThrowsAnyAsync<DbException>(() => migrator.MigrateAsync(old));
        Assert.Equal(applied, await db.Database.GetAppliedMigrationsAsync());
        Assert.Equal(new byte[] { 1, 2, 3 }, (await history.AsNoTracking().SingleAsync()).Registration);
        // Fixture-only removal to test a separate explicit grant binding guard.
        Assert.Equal(1, await history.Where(h => h.SlotId == slot).ExecuteDeleteAsync());
        var link = db.Set<V8SlotVolume>().Where(v => v.SlotId == slot && v.VolumeId == volume);
        Assert.Equal(1, await link.ExecuteUpdateAsync(u => u.SetProperty(x => x.PolicyGeneration, (int?)1)));
        await Assert.ThrowsAnyAsync<DbException>(() => migrator.MigrateAsync(old));
        Assert.Equal(applied, await db.Database.GetAppliedMigrationsAsync());
        Assert.Equal(1, (await link.AsNoTracking().SingleAsync()).PolicyGeneration);
        Assert.Equal(envelope, (await link.AsNoTracking().SingleAsync()).SignedEnvelope);
        // Remove only our synthetic fixture after proving both refusal paths.
        Assert.Equal(2, await db.Set<V8SlotVolume>().Where(v => v.SlotId == slot).ExecuteDeleteAsync());
        Assert.Equal(1, await db.Set<V8SlotAllowedOwner>().Where(o => o.SlotId == slot).ExecuteDeleteAsync());
        Assert.Equal(1, await db.V8VolumeSlots.Where(x => x.SlotId == slot).ExecuteDeleteAsync());
        Console.WriteLine($"V8_RECEIVER_SLOT_HISTORY_SCHEMA_{(pg ? "PG" : "SQLITE")} LEGACY_LINK_BYTES_UNCHANGED NULL_BINDING HISTORY_AND_BOUND_ROLLBACK_REFUSED");
    }

}
