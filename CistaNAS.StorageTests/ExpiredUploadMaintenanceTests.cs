using CistaNAS.Web.Models;
using CistaNAS.Web.Services;
using CistaNAS.Web.Storage;

namespace CistaNAS.StorageTests;

public sealed class ExpiredUploadMaintenanceTests
{
    private static readonly DateTimeOffset Cutoff = DateTimeOffset.UnixEpoch.AddDays(2);

    [Fact]
    public void ContinuationAdvancesOverExaminedEntriesWithoutRequiringTheirDeletion()
    {
        var items = Enumerable.Range(1, 17).Reverse().Select(i => Entry(i)).ToArray();
        var first = E2eeFileService.SelectExpiredOwnerUploadPage(items, "owner", Cutoff, null);
        Assert.Equal(Enumerable.Range(1, 16).Select(Id), first.Candidates.Select(entry => entry.FileId));
        Assert.Equal(Id(16), first.NextAfterFileId);

        var next = E2eeFileService.SelectExpiredOwnerUploadPage(items, "owner", Cutoff, first.NextAfterFileId);
        Assert.Equal(Id(17), Assert.Single(next.Candidates).FileId);
        Assert.Null(next.NextAfterFileId);
    }

    [Fact]
    public void PageExcludesPublishedRecentOtherOwnerAndNoncanonicalEntries()
    {
        var published = Entry(1);
        published.UploadPending = false;
        var recent = Entry(2);
        recent.CreatedAt = Cutoff.AddTicks(1);
        var other = Entry(3);
        other.OwnerUsername = "other";
        var noncanonical = Entry(4);
        noncanonical.FileId = "invalid";
        var eligible = Entry(5);
        var page = E2eeFileService.SelectExpiredOwnerUploadPage(
            [published, recent, other, noncanonical, eligible], "owner", Cutoff, null);
        Assert.Same(eligible, Assert.Single(page.Candidates));
        Assert.Null(page.NextAfterFileId);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task OnlyStrictDeletionReportsExhaustedRetries(bool strict)
    {
        var store = new FailingDeleteStore();
        Task Delete() => store.DeleteChunksWithRetryAsync("volume", Id(1), CancellationToken.None, throwOnFailure: strict);
        if (strict)
            await Assert.ThrowsAsync<IOException>(Delete);
        else
            await Delete();
        Assert.Equal(3, store.DeleteAttempts);
    }

    private static string Id(int value) => value.ToString("x32");

    private static E2eeFileEntry Entry(int value) => new()
    {
        FileId = Id(value),
        EncryptedName = "ignored-by-selection",
        OwnerUsername = "owner",
        CreatedAt = Cutoff,
        UploadPending = true,
    };

    private sealed class FailingDeleteStore : IChunkStore
    {
        public int DeleteAttempts { get; private set; }

        public Task DeleteChunksAsync(string volumeName, string objectId, CancellationToken ct = default)
        {
            DeleteAttempts++;
            return Task.FromException(new IOException("simulated fixture storage failure"));
        }

        public Task WriteChunkAsync(string volumeName, string objectId, int index, Stream data, CancellationToken ct = default)
            => throw new NotSupportedException();

        public Task<byte[]?> ReadChunkAsync(string volumeName, string objectId, int index, CancellationToken ct = default)
            => throw new NotSupportedException();

        public byte[]? ReadChunk(string volumeName, string objectId, int index) => throw new NotSupportedException();

        public Task<IReadOnlyList<int>> ListChunksAsync(string volumeName, string objectId, CancellationToken ct = default)
            => throw new NotSupportedException();

        public Task DeleteVolumeChunksAsync(string volumeName, CancellationToken ct = default)
            => throw new NotSupportedException();
    }
}
