using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CistaNAS.Tests;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Models;
using CistaNAS.Web.Services;
using CistaNAS.Web.Storage;
using CistaNAS.Web.Volume;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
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
            string objectId = $"{fileId}/versions/{Guid.NewGuid():N}";
            byte[] first = Enumerable.Repeat((byte)6, 23).ToArray();
            byte[] second = Enumerable.Repeat((byte)7, 17).ToArray();
            var store = new LocalStorageProvider(root.FullName);
            await Write("volume.json", new VolumeHeader
            {
                VolumeId = Guid.NewGuid().ToString("N"), EncryptionMode = "e2ee", StorageMode = "chunk"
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
                    E2eeCatalogDbCommit.PublishAsync(fault, publication.Id, fileId, op, 11, replacement));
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
            Assert.Equal(18, await E2eeCatalogDbCommit.PublishAsync(initial, publication.Id, fileId, op, 11, replacement));
            await using var retry = NewContext();
            Assert.Equal(18, await E2eeCatalogDbCommit.PublishAsync(retry, publication.Id, fileId, op, 11, replacement));
            await using var conflict = NewContext();
            await Assert.ThrowsAsync<E2eeCatalogConflictException>(() =>
                E2eeCatalogDbCommit.PublishAsync(conflict, publication.Id, fileId, Guid.NewGuid(), 11, replacement));
            await using var verify = NewContext();
            Assert.Equal(18, (await verify.Set<E2eeCatalogImport>().AsNoTracking().SingleAsync()).CatalogRevision);
            Assert.Equal(18, (await verify.Set<E2eeCatalogImportedEntry>().AsNoTracking().SingleAsync()).ContentGeneration);
            Assert.Equal(1, await verify.Set<E2eeCatalogSaveReceipt>().CountAsync());
            Assert.Equal(nextObjectId, (await verify.Set<E2eeCatalogImportedChunk>().AsNoTracking().SingleAsync(x => x.Index == 0)).ObjectId);
            Assert.Equal(changedSource, await store.ReadAsync(vol + "/catalog-e2ee.json"));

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
