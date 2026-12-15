using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Models;
using CistaNAS.Web.Services;
using CistaNAS.Web.Storage;
using CistaNAS.Web.Volume;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.StorageTests;

public sealed class E2eeCatalogShadowImportTests
{
    [Fact]
    public async Task ImportsLegacyChunkReferencesAndRejectsChangedSourceWithoutReplacingIt()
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

            await using var connection = new SqliteConnection("Data Source=:memory:");
            await connection.OpenAsync();
            await using var db = new AppDbContext(
                new DbContextOptionsBuilder<AppDbContext>().UseSqlite(connection).Options);
            await db.Database.EnsureCreatedAsync();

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

            catalog.Revision++;
            await Write("catalog-e2ee.json", catalog);
            await Assert.ThrowsAsync<InvalidOperationException>(() => E2eeCatalogShadowImport.RunAsync(db, store, vol));
            Assert.Equal(17, (await db.Set<E2eeCatalogImport>().AsNoTracking().SingleAsync()).CatalogRevision);

            async Task Write<T>(string path, T data)
            {
                using var stream = new MemoryStream(JsonSerializer.SerializeToUtf8Bytes(data));
                await store.WriteAtomicAsync($"{vol}/{path}", stream);
            }
        }
        finally { root.Delete(recursive: true); }
    }
}
