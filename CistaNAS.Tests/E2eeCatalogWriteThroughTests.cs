using CistaNAS.Web.Configuration;
using CistaNAS.Web.Models;
using CistaNAS.Web.Services;
using CistaNAS.Web.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace CistaNAS.Tests;

public partial class E2eeFileTests
{
    [Fact]
    public async Task CatalogListingCachePublishesOnlyCommittedWritesAndRejectsMismatchedRevision()
    {
        string volume = await MountE2eeAsync("catalog-cache-write-through");
        var storage = _sp.GetRequiredService<IStorageProvider>();
        var ttl = TimeSpan.FromSeconds(4);
        var memory = new MemoryE2eeCatalogSnapshotCache(10, 65_536, ttl, TimeProvider.System);
        var snapshots = new E2eeCatalogSnapshots(memory, ttl, 10, TimeProvider.System,
            NullLogger<E2eeCatalogSnapshots>.Instance);
        var options = _sp.GetRequiredService<IOptions<CistaNasOptions>>();
        var chunks = _sp.GetRequiredService<IChunkStore>();
        var reader = new E2eeFileService(_volumeService, storage, chunks, options, snapshots);
        // Some object-store SDKs close the request stream after uploading it.
        var writer = new E2eeFileService(_volumeService, new ClosingWriteStorage(storage), chunks, options, snapshots);
        var first = await reader.ListEntriesAsync(volume);
        Assert.Empty(first.Directories);

        var created = await writer.CreateDirectoryAsync(volume, new E2eeCreateDirectoryRequest("folder-created", null, null, null), "testuser");
        var after = await reader.ListEntriesAsync(volume);
        Assert.True(after.Revision > first.Revision);
        Assert.Equal(created.DirectoryId, Assert.Single(after.Directories).DirectoryId);

        string volumeId = _volumeService.GetMountedKeys(volume).Header.VolumeId!;
        string key = E2eeCatalogSnapshots.CacheKey(storage.RecoveryIdentity, volume, volumeId);
        var valid = (await memory.GetAsync(key, default))!;
        Assert.Equal(after.Revision, valid.Revision);
        Assert.True(valid.HasValidHash());
        await memory.StoreAsync(key, valid with { Revision = valid.Revision + 20 }, false, default);

        var recovered = await reader.ListEntriesAsync(volume);
        Assert.Equal(after.Revision, recovered.Revision);
        Assert.Equal(created.DirectoryId, Assert.Single(recovered.Directories).DirectoryId);
    }
    private sealed class ClosingWriteStorage(IStorageProvider inner) : IStorageProvider
    {
        public string RecoveryIdentity => inner.RecoveryIdentity;
        public Task<byte[]?> ReadAsync(string path, CancellationToken ct = default) => inner.ReadAsync(path, ct);
        public Task WriteAsync(string path, Stream content, CancellationToken ct = default) => inner.WriteAsync(path, content, ct);
        public async Task WriteAtomicAsync(string path, Stream content, CancellationToken ct = default)
        {
            await inner.WriteAtomicAsync(path, content, ct);
            content.Dispose();
        }
        public Task DeleteAsync(string path, CancellationToken ct = default) => inner.DeleteAsync(path, ct);
        public Task<bool> ExistsAsync(string path, CancellationToken ct = default) => inner.ExistsAsync(path, ct);
        public Task<IReadOnlyList<string>> ListAsync(string? prefix = null, CancellationToken ct = default) => inner.ListAsync(prefix, ct);
        public Task<IDisposable> AcquireLockAsync(string path, CancellationToken ct = default) => inner.AcquireLockAsync(path, ct);
        public void RemoveLock(string path) => inner.RemoveLock(path);
    }
}
