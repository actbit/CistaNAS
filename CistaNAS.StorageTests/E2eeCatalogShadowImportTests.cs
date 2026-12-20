using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CistaNAS.Tests;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Models;
using CistaNAS.Web.Services;
using CistaNAS.Web.Storage;
using CistaNAS.Web.Volume;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Npgsql;

namespace CistaNAS.StorageTests;

public sealed class E2eeCatalogShadowImportTests
{
    [Fact]
    public async Task ImportsLegacyChunkReferencesAndRejectsChangedSourceWithoutReplacingIt()
    {
        await using var connection = new SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync();
        await CheckAsync(new DbContextOptionsBuilder<AppDbContext>().UseSqlite(connection).Options);
    }

    [Fact]
    public async Task SqliteWalReaderSeesCommittedSnapshotWhileWriterHoldsItsTransaction()
    {
        var root = Directory.CreateTempSubdirectory("cistanas-wal-snapshot-");
        try
        {
            var options = new DbContextOptionsBuilder<AppDbContext>()
                .UseSqlite(new SqliteConnectionStringBuilder
                {
                    DataSource = Path.Combine(root.FullName, "catalog.db"),
                    Pooling = false,
                    DefaultTimeout = 1
                }.ToString()).Options;
            const string catalogId = "fixture";
            var fileId = Guid.NewGuid().ToString("N");
            var oldObject = $"{fileId}/versions/{Guid.NewGuid():N}";
            var newObject = $"{fileId}/versions/{Guid.NewGuid():N}";
            var hash = new string('A', 64);
            E2eeCatalogImportedEntry Encode(long generation, string objectId) =>
                E2eeCatalogDbSnapshot.EncodeFile(catalogId, new E2eeFileEntry
                {
                    FileId = fileId, EncryptedName = "opaque", EncryptedLength = 27,
                    ChunkCount = 1, ContentGeneration = generation, ChunkSizes = [27],
                    ChunkHashes = [hash], ChunkObjectIds = [objectId]
                });

            await using var writer = new AppDbContext(options);
            await writer.Database.EnsureCreatedAsync();
            await writer.Database.OpenConnectionAsync();
            await using (var wal = writer.Database.GetDbConnection().CreateCommand())
            {
                wal.CommandText = "PRAGMA journal_mode=WAL;";
                Assert.Equal("wal", await wal.ExecuteScalarAsync());
            }
            writer.Set<E2eeCatalogImport>().Add(new E2eeCatalogImport
            {
                Id = catalogId, SourceSha256 = hash, CatalogRevision = 3, Entries = [Encode(3, oldObject)]
            });
            await writer.SaveChangesAsync();
            writer.ChangeTracker.Clear();

            await using var transaction = await writer.Database.BeginTransactionAsync();
            var pending = await writer.Set<E2eeCatalogImport>()
                .Include(x => x.Entries).ThenInclude(x => x.Chunks).SingleAsync();
            pending.CatalogRevision = 4;
            E2eeCatalogDbStore.ApplyEntry(writer, pending.Entries.Single(), Encode(4, newObject));
            await writer.SaveChangesAsync();

            await using var reader = new AppDbContext(options);
            var old = await E2eeCatalogDbSnapshot.LoadAsync(reader, catalogId);
            Assert.Equal(3, old.Revision);
            Assert.Equal(3, old.Files[fileId].ContentGeneration);
            Assert.Equal(oldObject, old.Files[fileId].ChunkObjectIds[0]);

            await transaction.CommitAsync();
            var updated = await E2eeCatalogDbSnapshot.LoadAsync(reader, catalogId);
            Assert.Equal(4, updated.Revision);
            Assert.Equal(4, updated.Files[fileId].ContentGeneration);
            Assert.Equal(newObject, updated.Files[fileId].ChunkObjectIds[0]);
        }
        finally { root.Delete(recursive: true); }
    }

    [SkippableFact]
    public async Task PostgreSqlPublishesAtomicallyAndReplaysTheCommittedGeneration()
    {
        string? cs = Environment.GetEnvironmentVariable("CISTANAS_QA_RECEIPTS_POSTGRES");
        if (!string.IsNullOrEmpty(cs))
        {
            var endpoint = new NpgsqlConnectionStringBuilder(cs);
            Assert.Equal("127.0.0.1", endpoint.Host);
            Assert.StartsWith("cista_receipts_qa_", endpoint.Database);
            await CheckPostgresAsync(cs);
            return;
        }

        var fixture = new PostgresContainerFixture();
        try
        {
            await fixture.InitializeAsync();
            Skip.IfNot(fixture.Available, fixture.LastError);
            await CheckPostgresAsync(await fixture.CreateTestDatabaseAsync());
        }
        finally { await fixture.DisposeAsync(); }
    }

    [Fact]
    public void PendingRowsAreKeptSeparateFromTheCommittedGeneration()
    {
        const string catalogId = "fixture";
        string fileId = Guid.NewGuid().ToString("N");
        string committed = $"{fileId}/versions/{Guid.NewGuid():N}";
        string pending = $"{fileId}/versions/{Guid.NewGuid():N}";
        string sha256 = new('A', 64);
        var file = new E2eeFileEntry
        {
            FileId = fileId, EncryptedName = "opaque", EncryptedLength = 23, ChunkCount = 1,
            ContentGeneration = 5, ChunkSizes = [23], ChunkHashes = [sha256], ChunkObjectIds = [committed],
            PendingLeaseHash = sha256, WriteLeaseToken = "must-not-persist",
            PendingChunks = new() { [0] = new() { ObjectId = pending, Size = 17, Hash = sha256, Revision = 1, KeyEpoch = 0 } }
        };
        var row = E2eeCatalogDbSnapshot.EncodeFile(catalogId, file);
        var snapshot = new E2eeCatalogImport
        {
            Id = catalogId, SourceSha256 = sha256, CatalogRevision = 6, Entries = [row]
        };
        Assert.Equal(23, file.ChunkSizes[0]);
        Assert.Equal("must-not-persist", file.WriteLeaseToken);
        Assert.Throws<InvalidDataException>(() => E2eeCatalogDbSnapshot.Read(snapshot));
        var stored = E2eeCatalogDbSnapshot.Read(snapshot, includeStaging: true).Files[fileId];
        Assert.Equal(5, stored.ContentGeneration);
        Assert.Equal(committed, stored.ChunkObjectIds[0]);
        Assert.Equal(pending, stored.PendingChunks![0].ObjectId);
        Assert.Null(stored.WriteLeaseToken);
    }

    private static Task CheckPostgresAsync(string connectionString)
        => CheckAsync(new DbContextOptionsBuilder<AppDbContext>().UseNpgsql(connectionString,
            o => o.MigrationsAssembly("CistaNAS.Web.Migrations.PostgreSql")).Options, postgres: true);

    private static async Task CheckAsync(DbContextOptions<AppDbContext> options, bool postgres = false)
    {
        var root = Directory.CreateTempSubdirectory("cistanas-shadow-import-");
        try
        {
            const string vol = "test-shadow";
            string fileId = Guid.NewGuid().ToString("N");
            Guid volumeId = Guid.NewGuid();
            string objectId = $"{fileId}/versions/{Guid.NewGuid():N}";
            byte[] first = Enumerable.Repeat((byte)6, 23).ToArray();
            byte[] second = Enumerable.Repeat((byte)7, 17).ToArray();
            var store = new LocalStorageProvider(root.FullName);
            await Write("volume.json", new VolumeHeader
            {
                VolumeId = volumeId.ToString("N"), EncryptionMode = "e2ee", StorageMode = "chunk"
            });
            var catalog = new E2eeCatalog { Revision = 17 };
            catalog.Files.Add(fileId, new E2eeFileEntry
            {
                FileId = fileId, EncryptedName = "opaque", EncryptedLength = 40, ChunkCount = 2,
                ContentGeneration = 11, ChunkSizes = [23, 17], ChunkHashes = [Convert.ToHexString(SHA256.HashData(first)), Convert.ToHexString(SHA256.HashData(second))],
                ChunkObjectIds = [objectId], ChunkRevisions = [4], ChunkKeyEpochs = [2], KeyEpoch = 1,
                WriteLeaseToken = "test-raw-token-must-not-import"
            });
            await Write("catalog-e2ee.json", catalog);
            byte[] original = (await store.ReadAsync(vol + "/catalog-e2ee.json"))!;

            await using var db = new AppDbContext(options);
            if (postgres)
            {
                Assert.Empty(await db.Database.GetAppliedMigrationsAsync());
                await db.Database.MigrateAsync();
            }
            else await db.Database.EnsureCreatedAsync();

            var chunksStore = new S3ChunkStore(store);
            using var firstObject = new MemoryStream(first);
            await chunksStore.WriteChunkAsync(vol, objectId, 0, firstObject);
            await Assert.ThrowsAsync<InvalidDataException>(() =>
                E2eeCatalogShadowImport.RunAsync(db, store, vol, chunksStore));
            Assert.Empty(await db.Set<E2eeCatalogImport>().AsNoTracking().ToListAsync());
            using var secondObject = new MemoryStream(second);
            await chunksStore.WriteChunkAsync(vol, fileId, 1, secondObject);
            Assert.Equal((1, 2, false), await E2eeCatalogShadowImport.RunAsync(db, store, vol, chunksStore));
            Assert.Equal((1, 2, true), await E2eeCatalogShadowImport.RunAsync(db, store, vol));
            string sourceId = store.RecoveryIdentity;
            Assert.Equal((17, 1, 2), await E2eeCatalogDbRestoreVerifier.VerifyAsync(db, store, chunksStore, vol, volumeId, sourceId));
            await Assert.ThrowsAsync<InvalidDataException>(() =>
                E2eeCatalogDbRestoreVerifier.VerifyAsync(db, store, chunksStore, vol, Guid.NewGuid(), sourceId));
            using var invalidObject = new MemoryStream(new byte[second.Length]);
            await chunksStore.WriteChunkAsync(vol, fileId, 1, invalidObject);
            await Assert.ThrowsAsync<InvalidDataException>(() =>
                E2eeCatalogDbRestoreVerifier.VerifyAsync(db, store, chunksStore, vol, volumeId, sourceId));
            using var repairedObject = new MemoryStream(second);
            await chunksStore.WriteChunkAsync(vol, fileId, 1, repairedObject);
            Assert.Equal(original, await store.ReadAsync(vol + "/catalog-e2ee.json"));
            var entry = await db.Set<E2eeCatalogImportedEntry>().AsNoTracking().SingleAsync();
            Assert.DoesNotContain("test-raw-token-must-not-import", Encoding.UTF8.GetString(entry.Metadata));
            Assert.Equal(11, entry.ContentGeneration);
            var chunks = await db.Set<E2eeCatalogImportedChunk>().AsNoTracking().OrderBy(x => x.Index).ToListAsync();
            Assert.Equal(new[] { objectId, fileId }, chunks.Select(x => x.ObjectId));
            Assert.Equal(new[] { 4, 0 }, chunks.Select(x => x.Revision));
            Assert.Equal(new[] { 2, 1 }, chunks.Select(x => x.KeyEpoch));

            var rows = await db.Set<E2eeCatalogImport>().AsNoTracking()
                .Include(x => x.Entries).ThenInclude(x => x.Chunks).SingleAsync();
            rows.Entries.Single().Chunks.Reverse();
            var reconstructed = E2eeCatalogDbSnapshot.Read(rows);
            Assert.Equal(17, reconstructed.Revision);
            var file = reconstructed.Files[fileId];
            Assert.Equal(11, file.ContentGeneration);
            Assert.Equal(40, file.EncryptedLength);
            Assert.Equal(new[] { objectId, fileId }, file.ChunkObjectIds);
            Assert.Equal(new[] { 23, 17 }, file.ChunkSizes);
            Assert.Equal(new[] { 4, 0 }, file.ChunkRevisions);
            Assert.Equal(new[] { 2, 1 }, file.ChunkKeyEpochs);
            rows.Entries.Single().Chunks.RemoveAt(0);
            Assert.Throws<InvalidDataException>(() => E2eeCatalogDbSnapshot.Read(rows));
            string importId = E2eeCatalogShadowImport.GetCatalogId(store, volumeId);
            string originalDigest = Convert.ToHexString(SHA256.HashData(original));
            var epoch = Guid.NewGuid();
            await using var probe = NewContext();
            Assert.Null(await E2eeCatalogDbCutover.InspectAsync(probe, store, vol, volumeId));
            var headerForRouting = new VolumeHeader
            {
                VolumeId = volumeId.ToString("N"), EncryptionMode = "e2ee", StorageMode = "chunk"
            };
            using var routingServices = new ServiceCollection()
                .AddScoped<AppDbContext>(_ => new AppDbContext(options)).BuildServiceProvider();
            using var host = new HostBuilder().UseEnvironment(Environments.Production).Build();
            var router = Router();
            await router.ValidateMountAsync(vol, headerForRouting);
            Assert.False(router.Targets(vol));
            // A crash after the DB commit but before the object-store write must
            // never choose the still-present JSON as authoritative.
            await using (var half = NewContext())
            {
                var rootRow = await half.Set<E2eeCatalogImport>().SingleAsync();
                rootRow.AuthorityEpoch = epoch;
                rootRow.AuthorityBaselineRevision = 17;
                await half.SaveChangesAsync();
            }
            await Assert.ThrowsAsync<InvalidDataException>(() =>
                E2eeCatalogDbCutover.InspectAsync(probe, store, vol, volumeId));
            await Assert.ThrowsAsync<InvalidDataException>(() => router.ValidateMountAsync(vol, headerForRouting));
            Assert.False(router.Targets(vol));
            await using var wrongEpoch = NewContext();
            await Assert.ThrowsAsync<InvalidDataException>(() =>
                E2eeCatalogDbCutover.RecordPreparedAsync(wrongEpoch, store, vol, volumeId, Guid.NewGuid(), 17, originalDigest));
            await using var resume = NewContext();
            var activated = await E2eeCatalogDbCutover.RecordPreparedAsync(resume, store, vol, volumeId, epoch, 17, originalDigest);
            Assert.Equal(importId, activated.CatalogId);
            Assert.Equal(epoch, activated.Epoch);
            Assert.Equal(activated, await E2eeCatalogDbCutover.InspectAsync(probe, store, vol, volumeId));
            if (postgres)
            {
                await router.ValidateMountAsync(vol, headerForRouting);
                Assert.True(router.Targets(vol));
                Assert.Equal(importId, router.RequireCatalogId(vol, headerForRouting.VolumeId));
                Assert.Equal(epoch, router.MountedFence(vol).Epoch);
            }
            else await Assert.ThrowsAsync<VolumeException>(() => router.ValidateMountAsync(vol, headerForRouting));
            await Assert.ThrowsAsync<VolumeException>(() => Router(auto: false).ValidateMountAsync(vol, headerForRouting));
            await Assert.ThrowsAsync<VolumeException>(() => Router(paired: false).ValidateMountAsync(vol, headerForRouting));
            await Assert.ThrowsAsync<VolumeException>(() => Router(legacyBackup: true).ValidateMountAsync(vol, headerForRouting));
            await using var repeated = NewContext();
            Assert.Equal(activated, await E2eeCatalogDbCutover.RecordPreparedAsync(repeated, store, vol, volumeId, epoch, 17, originalDigest));
            await using (var wrongRestore = NewContext())
            {
                var restored = await wrongRestore.Set<E2eeCatalogImport>().SingleAsync();
                restored.AuthorityEpoch = Guid.NewGuid();
                await wrongRestore.SaveChangesAsync();
                await Assert.ThrowsAsync<InvalidDataException>(() =>
                    E2eeCatalogDbCutover.InspectAsync(probe, store, vol, volumeId));
                restored.AuthorityEpoch = epoch;
                await wrongRestore.SaveChangesAsync();
            }
            E2eeCatalogDbRouter Router(bool? auto = null, bool paired = true, bool legacyBackup = false,
                IStorageProvider? storage = null, Guid? explicitEpoch = null)
            {
                var config = new CistaNasOptions();
                config.Database.Provider = postgres ? "postgresql" : "sqlite";
                config.Database.E2eeManualPairedBackups = paired;
                if (auto.HasValue) config.Database.E2eeAutoSelectPreparedCatalogs = auto.Value;
                if (explicitEpoch.HasValue) config.Database.E2eeAuthoritativeVolumes.Add(new()
                {
                    Name = vol, VolumeId = volumeId.ToString("N"), Epoch = explicitEpoch.Value.ToString("N")
                });
                config.Backup.Enabled = legacyBackup;
                return new E2eeCatalogDbRouter(routingServices.GetRequiredService<IServiceScopeFactory>(),
                    storage ?? store, host.Services.GetRequiredService<IHostEnvironment>(), Options.Create(config));
            }

            using (var malformed = new MemoryStream("not a witness"u8.ToArray()))
                await store.WriteAtomicAsync(vol + "/" + E2eeCatalogDbCutover.MarkerName, malformed);
            await Assert.ThrowsAsync<InvalidDataException>(() =>
                E2eeCatalogDbCutover.InspectAsync(probe, store, vol, volumeId));
            await Write(E2eeCatalogDbCutover.MarkerName, activated);
            Assert.Equal(activated, await E2eeCatalogDbCutover.InspectAsync(probe, store, vol, volumeId));
            Assert.Equal(original, await store.ReadAsync(vol + "/catalog-e2ee.json"));

            var freshEpoch = Guid.NewGuid();
            await using (var rotate = NewContext())
            {
                var rotated = await E2eeCatalogDbCutover.RotateRecoveryEpochAsync(rotate, store, vol, volumeId, epoch, freshEpoch, 17);
                Assert.Equal(freshEpoch, rotated.Epoch);
                Assert.Equal(activated.BaselineRevision, rotated.BaselineRevision);
                Assert.Equal(rotated, await E2eeCatalogDbCutover.InspectAsync(probe, store, vol, volumeId));
                await using var again = NewContext();
                Assert.Equal(rotated, await E2eeCatalogDbCutover.RotateRecoveryEpochAsync(again, store, vol, volumeId, epoch, freshEpoch, 17));
                await using var conflictEpoch = NewContext();
                await Assert.ThrowsAsync<InvalidDataException>(() =>
                    E2eeCatalogDbCutover.RotateRecoveryEpochAsync(conflictEpoch, store, vol, volumeId, epoch, Guid.NewGuid(), 17));
            }
            epoch = freshEpoch;
            Assert.Equal(original, await store.ReadAsync(vol + "/catalog-e2ee.json"));

            catalog.Revision++;
            await Write("catalog-e2ee.json", catalog);
            await Assert.ThrowsAsync<InvalidOperationException>(() => E2eeCatalogShadowImport.RunAsync(db, store, vol));
            Assert.Equal(17, (await db.Set<E2eeCatalogImport>().AsNoTracking().SingleAsync()).CatalogRevision);

            var changedSource = (await store.ReadAsync(vol + "/catalog-e2ee.json"))!;
            await using var initial = NewContext();
            var publication = await initial.Set<E2eeCatalogImport>().AsNoTracking()
                .Include(x => x.Entries).ThenInclude(x => x.Chunks).SingleAsync();
            var replacement = publication.Entries.Single();
            var metadata = JsonSerializer.Deserialize<E2eeFileEntry>(replacement.Metadata)!;
            metadata.ContentGeneration = replacement.ContentGeneration = 18;
            replacement.Metadata = JsonSerializer.SerializeToUtf8Bytes(metadata);
            var op = Guid.NewGuid();
            string hash = E2eeCatalogDbCommit.RequestFingerprint("fixture-recovery", publication.Id, fileId,
                "fixture-actor", "fixture-lease-hash", 11, 40, 2, 17);

            string nextObjectId = $"{fileId}/versions/{Guid.NewGuid():N}";
            replacement.Chunks.Single(x => x.Index == 0).ObjectId = nextObjectId;
            await using (var fault = NewContext())
            {
                if (postgres)
                {
                    await fault.Database.ExecuteSqlRawAsync("""CREATE FUNCTION fixture_fail_receipt() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture failure'; END; $$;""");
                    await fault.Database.ExecuteSqlRawAsync("""CREATE TRIGGER fail_receipt BEFORE INSERT ON "E2eeCatalogSaveReceipts" FOR EACH ROW EXECUTE FUNCTION fixture_fail_receipt();""");
                }
                else await fault.Database.ExecuteSqlRawAsync(
                    "CREATE TRIGGER fail_receipt BEFORE INSERT ON E2eeCatalogSaveReceipts BEGIN SELECT RAISE(ABORT, 'fixture failure'); END;");
                await Assert.ThrowsAsync<DbUpdateException>(() =>
                    E2eeCatalogDbCommit.PublishAsync(fault, publication.Id, fileId, op, 11, hash, replacement));
            }
            await using (var beforeRetry = NewContext())
            {
                Assert.Equal(17, (await beforeRetry.Set<E2eeCatalogImport>().AsNoTracking().SingleAsync()).CatalogRevision);
                Assert.Equal(11, (await beforeRetry.Set<E2eeCatalogImportedEntry>().AsNoTracking().SingleAsync()).ContentGeneration);
                Assert.Equal(objectId, (await beforeRetry.Set<E2eeCatalogImportedChunk>().AsNoTracking().SingleAsync(x => x.Index == 0)).ObjectId);
                Assert.Equal(0, await beforeRetry.Set<E2eeCatalogSaveReceipt>().CountAsync());
                if (postgres) await beforeRetry.Database.ExecuteSqlRawAsync("""DROP TRIGGER fail_receipt ON "E2eeCatalogSaveReceipts";""");
                else await beforeRetry.Database.ExecuteSqlRawAsync("DROP TRIGGER fail_receipt;");
            }
            // A lost response retries with a new context and must return the same result.
            Assert.Equal(18, await E2eeCatalogDbCommit.PublishAsync(initial, publication.Id, fileId, op, 11, hash, replacement));
            await using var retry = NewContext();
            Assert.Equal(18, await E2eeCatalogDbCommit.PublishAsync(retry, publication.Id, fileId, op, 11, hash, replacement));
            var validFence = new E2eeCatalogDbFence(epoch, 17);
            Assert.Equal(18, await E2eeCatalogDbCommit.FindAsync(retry, publication.Id, fileId, op, 11, hash, fence: validFence));
            var staleFence = new E2eeCatalogDbFence(Guid.NewGuid(), 17);
            await Assert.ThrowsAsync<InvalidDataException>(() => E2eeCatalogDbCommit.FindAsync(retry,
                publication.Id, fileId, op, 11, hash, fence: staleFence));
            await Assert.ThrowsAsync<InvalidDataException>(() => E2eeCatalogDbSnapshot.LoadAsync(retry,
                publication.Id, fence: staleFence));
            string changedHash = E2eeCatalogDbCommit.RequestFingerprint("fixture-recovery", publication.Id, fileId,
                "fixture-actor", "fixture-lease-hash", 11, 41, 2, 17);
            await Assert.ThrowsAsync<E2eeCatalogConflictException>(() =>
                E2eeCatalogDbCommit.FindAsync(retry, publication.Id, fileId, op, 11, changedHash));
            Assert.Null(await E2eeCatalogDbCommit.FindAsync(retry, publication.Id, fileId, Guid.NewGuid(), 11, hash));
            await using var conflict = NewContext();
            await Assert.ThrowsAsync<E2eeCatalogConflictException>(() =>
                E2eeCatalogDbCommit.PublishAsync(conflict, publication.Id, fileId, Guid.NewGuid(), 11, hash, replacement));
            await using var verify = NewContext();
            Assert.Equal(18, (await verify.Set<E2eeCatalogImport>().AsNoTracking().SingleAsync()).CatalogRevision);
            Assert.Equal(18, (await verify.Set<E2eeCatalogImportedEntry>().AsNoTracking().SingleAsync()).ContentGeneration);
            Assert.Equal(1, await verify.Set<E2eeCatalogSaveReceipt>().CountAsync());
            Assert.Equal(nextObjectId, (await verify.Set<E2eeCatalogImportedChunk>().AsNoTracking().SingleAsync(x => x.Index == 0)).ObjectId);
            var confirmed = await E2eeCatalogDbSnapshot.LoadAsync(verify, publication.Id);
            Assert.Equal(18, confirmed.Revision);
            Assert.Equal(18, confirmed.Files[fileId].ContentGeneration);
            Assert.Equal(nextObjectId, confirmed.Files[fileId].ChunkObjectIds[0]);
            await Assert.ThrowsAsync<InvalidDataException>(() =>
                E2eeCatalogDbSnapshot.LoadAsync(verify, new string('0', 64)));
            await using var noChange = NewContext();
            var unchanged = E2eeCatalogDbSnapshot.EncodeFile(publication.Id, confirmed.Files[fileId]);
            Assert.Equal(18, await E2eeCatalogDbCommit.PublishAsync(noChange, publication.Id, fileId,
                Guid.NewGuid(), 18,
                E2eeCatalogDbCommit.RequestFingerprint("fixture-recovery", publication.Id, fileId,
                    "fixture-actor", "fixture-lease-hash", 18, 40, 2, 18), unchanged));
            await using var refresh = NewContext();
            confirmed = await E2eeCatalogDbSnapshot.LoadAsync(refresh, publication.Id);
            Assert.Equal(19, confirmed.Revision);
            Assert.Equal(18, confirmed.Files[fileId].ContentGeneration);

            string stagedObject = $"{fileId}/versions/{Guid.NewGuid():N}";
            confirmed.Files[fileId].PendingLeaseHash = new string('B', 64);
            confirmed.Files[fileId].PendingChunks = new()
            {
                [0] = new() { ObjectId = stagedObject, Size = 23, Hash = new string('A', 64), Revision = 5, KeyEpoch = 2 }
            };
            await using var stage = NewContext();
            await E2eeCatalogDbStore.SaveAsync(stage, publication.Id, confirmed);
            Assert.Equal(20, confirmed.Revision);
            await using var readAfterStage = NewContext();
            var staged = await E2eeCatalogDbSnapshot.LoadAsync(readAfterStage, publication.Id, includeStaging: true);
            Assert.Equal(18, staged.Files[fileId].ContentGeneration);
            Assert.Equal(nextObjectId, staged.Files[fileId].ChunkObjectIds[0]);
            Assert.Equal(stagedObject, staged.Files[fileId].PendingChunks![0].ObjectId);
            var protectedObjects = ChunkGarbageCollector.E2eeReferencedObjects(staged);
            Assert.Contains(nextObjectId, protectedObjects);
            Assert.Contains(stagedObject, protectedObjects);
            Assert.Contains(fileId, protectedObjects);
            staged.Files[fileId].ChunkObjectIds[0] = stagedObject;
            await using var wrong = NewContext();
            await Assert.ThrowsAsync<E2eeCatalogConflictException>(() =>
                E2eeCatalogDbStore.SaveAsync(wrong, publication.Id, staged));
            staged.Files[fileId].ChunkObjectIds[0] = nextObjectId;
            staged.Files[fileId].UploadPending = true;
            await using var unpublish = NewContext();
            await Assert.ThrowsAsync<E2eeCatalogConflictException>(() =>
                E2eeCatalogDbStore.SaveAsync(unpublish, publication.Id, staged));
            Assert.Equal(changedSource, await store.ReadAsync(vol + "/catalog-e2ee.json"));

            await using var sourceRead = NewContext();
            var sourceCatalog = await E2eeCatalogDbSnapshot.LoadAsync(sourceRead, publication.Id, includeStaging: true);
            sourceCatalog.Files[fileId].PendingChunks = null;
            sourceCatalog.Files[fileId].PendingLeaseHash = null;
            await using (var clear = NewContext()) await E2eeCatalogDbStore.SaveAsync(clear, publication.Id, sourceCatalog);
            var destinationStore = new LocalStorageProvider(Path.Combine(root.FullName, "secondary-store"));
            using (var headerCopy = new MemoryStream((await store.ReadAsync(vol + "/volume.json"))!))
                await destinationStore.WriteAtomicAsync(vol + "/volume.json", headerCopy);
            var destinationChunks = new S3ChunkStore(destinationStore);
            using (var firstCopy = new MemoryStream(first))
                await destinationChunks.WriteChunkAsync(vol, nextObjectId, 0, firstCopy);
            using (var secondCopy = new MemoryStream(second))
                await destinationChunks.WriteChunkAsync(vol, fileId, 1, secondCopy);

            Assert.Null(await destinationStore.ReadAsync(vol + "/catalog-e2ee.json"));
            await using var verifyDestination = NewContext();
            Assert.Equal((sourceCatalog.Revision, 1, 2), await E2eeCatalogDbRestoreVerifier.VerifyAsync(
                verifyDestination, destinationStore, destinationChunks, vol, volumeId, store.RecoveryIdentity));
            var destinationEpoch = Guid.NewGuid();
            await using var rebind = NewContext();
            var rebound = await E2eeCatalogDbCutover.BindRestoredCopyAsync(rebind, destinationStore, vol, volumeId,
                store.RecoveryIdentity, epoch, destinationEpoch, sourceCatalog.Revision);
            await using var readRebound = NewContext();
            Assert.NotEqual(publication.Id, rebound.CatalogId);
            Assert.Equal(rebound, await E2eeCatalogDbCutover.InspectAsync(readRebound, destinationStore, vol, volumeId));
            if (postgres)
            {
                var restoredRouter = Router(storage: destinationStore);
                await restoredRouter.ValidateMountAsync(vol, headerForRouting);
                Assert.Equal(rebound.CatalogId, restoredRouter.RequireCatalogId(vol, headerForRouting.VolumeId));
                Assert.Equal(destinationEpoch, restoredRouter.MountedFence(vol).Epoch);
                await Assert.ThrowsAsync<VolumeException>(() => Router(storage: destinationStore, explicitEpoch: epoch)
                    .ValidateMountAsync(vol, headerForRouting));
            }
            Assert.Equal(0, await readRebound.Set<E2eeCatalogSaveReceipt>().CountAsync(x => x.ImportId == rebound.CatalogId));
            var restoredCopy = await E2eeCatalogDbSnapshot.LoadAsync(readRebound, rebound.CatalogId,
                fence: new E2eeCatalogDbFence(destinationEpoch, sourceCatalog.Revision));
            Assert.Equal(sourceCatalog.Files[fileId].ContentGeneration, restoredCopy.Files[fileId].ContentGeneration);
            Assert.Equal(sourceCatalog.Files[fileId].ChunkObjectIds, restoredCopy.Files[fileId].ChunkObjectIds);
            var fileOnly = await E2eeCatalogDbSnapshot.LoadAsync(readRebound, rebound.CatalogId,
                fence: new E2eeCatalogDbFence(destinationEpoch, sourceCatalog.Revision), fileId: fileId);
            Assert.Equal(restoredCopy.Files[fileId].ChunkHashes, Assert.Single(fileOnly.Files).Value.ChunkHashes);
            var absent = await E2eeCatalogDbSnapshot.LoadAsync(readRebound, rebound.CatalogId,
                fence: new E2eeCatalogDbFence(destinationEpoch, sourceCatalog.Revision), fileId: Guid.NewGuid().ToString("N"));
            Assert.Empty(absent.Files);
            Assert.Equal(epoch, (await E2eeCatalogDbCutover.InspectAsync(readRebound, store, vol, volumeId))!.Epoch);
            await using var againDestination = NewContext();
            Assert.Equal(rebound, await E2eeCatalogDbCutover.BindRestoredCopyAsync(againDestination,
                destinationStore, vol, volumeId, store.RecoveryIdentity, epoch, destinationEpoch, sourceCatalog.Revision));

            AppDbContext NewContext() => new(options);

            async Task Write<T>(string path, T data)
            {
                using var stream = new MemoryStream(JsonSerializer.SerializeToUtf8Bytes(data));
                await store.WriteAtomicAsync($"{vol}/{path}", stream);
            }
        }
        finally { root.Delete(recursive: true); }
    }
}
