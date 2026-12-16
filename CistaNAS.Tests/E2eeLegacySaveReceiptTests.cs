using CistaNAS.Web.Configuration;
using CistaNAS.Web.Models;
using CistaNAS.Web.Services;
using CistaNAS.Web.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace CistaNAS.Tests;

public partial class E2eeFileTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task PersonalCatalogSaveReceipt_IsAtomicAndReplaysWithoutPublishing(bool failBeforeCommit)
    {
        var options = _sp.GetRequiredService<IOptions<CistaNasOptions>>();
        options.Value.Storage.Provider = "s3";
        string volume = await MountE2eeAsync("personal-save-receipt");
        var service = GetE2eeFileService();
        string file = (await service.CreateFileAsync(volume, new("enc", 100, 1), "testuser")).FileId;
        using (var initial = new MemoryStream(new byte[100]))
            await service.UploadChunkAsync(volume, file, 0, initial, 100);
        long previous = await service.FinalizeFileAsync(volume, file, new(100, 1));
        const string lease = "current-lease";
        using (var replacement = new MemoryStream(Enumerable.Repeat((byte)42, 100).ToArray()))
            await service.UploadChunkAsync(volume, file, 0, replacement, 100, replace: true, leaseToken: lease);

        var request = new E2eeFinalizeFileRequest(100, 1, OperationId: Guid.NewGuid(), ExpectedContentGeneration: previous);
        var storage = _sp.GetRequiredService<IStorageProvider>();
        var chunks = _sp.GetRequiredService<IChunkStore>();
        if (failBeforeCommit)
        {
            var failing = new E2eeFileService(_volumeService,
                new FailCatalogWriteStorage(storage) { FailCatalogWrites = true }, chunks, options);
            await Assert.ThrowsAsync<IOException>(() => failing.FinalizeFileAsync(volume, file, request, leaseToken: lease, actor: "testuser"));
            Assert.Equal(previous, Assert.Single((await service.ListEntriesAsync(volume)).Files).ContentGeneration);
        }

        long committed = await service.FinalizeFileAsync(volume, file, request, leaseToken: lease, actor: "testuser");
        long revision = (await service.ListEntriesAsync(volume)).Revision;
        var reopened = new E2eeFileService(_volumeService, storage, chunks, options);
        Assert.True(committed > previous);
        Assert.Equal(committed, await reopened.FinalizeFileAsync(volume, file, request, leaseToken: lease, actor: "testuser"));
        Assert.Equal(revision, (await reopened.ListEntriesAsync(volume)).Revision);
        await Assert.ThrowsAsync<E2eeCatalogConflictException>(() =>
            reopened.FinalizeFileAsync(volume, file, request with { ActualEncryptedLength = 99 }, leaseToken: lease, actor: "testuser"));
        await Assert.ThrowsAsync<E2eeCatalogConflictException>(() =>
            reopened.FinalizeFileAsync(volume, file, request with { OperationId = Guid.NewGuid() }, leaseToken: lease, actor: "testuser"));
        const string otherLease = "replacement-lease";
        using (var later = new MemoryStream(Enumerable.Repeat((byte)84, 100).ToArray()))
            await reopened.UploadChunkAsync(volume, file, 0, later, 100, replace: true, leaseToken: otherLease);
        await Assert.ThrowsAsync<E2eeCatalogConflictException>(() =>
            reopened.FinalizeFileAsync(volume, file, request, leaseToken: lease, actor: "testuser"));
        long newer = await reopened.FinalizeFileAsync(volume, file,
            request with { OperationId = Guid.NewGuid(), ExpectedContentGeneration = committed }, leaseToken: otherLease, actor: "testuser");
        Assert.True(newer > committed);
        long newerRevision = (await reopened.ListEntriesAsync(volume)).Revision;
        await Assert.ThrowsAsync<E2eeCatalogConflictException>(() =>
            reopened.FinalizeFileAsync(volume, file, request, leaseToken: lease, actor: "testuser"));
        Assert.Equal(newerRevision, (await reopened.ListEntriesAsync(volume)).Revision);
    }
}
