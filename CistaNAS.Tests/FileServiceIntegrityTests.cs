using System.Net.Http;
using System.Net.Http.Headers;
using CistaNAS.Web.Api;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using CistaNAS.Shared;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Journal;
using CistaNAS.Web.Models;
using CistaNAS.Web.Services;
using CistaNAS.Web.Storage;
using Microsoft.Extensions.Options;
using Xunit.Abstractions;

namespace CistaNAS.Tests;

public sealed class FileServiceIntegrityTests(ITestOutputHelper output)
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LongName_ChunkedUploadAndPatchUseShortIndependentObjectIds(bool emoji)
    {
        await using var fixture = await Fixture.CreateAsync(chunked: true, encrypted: true);
        string name = emoji ? string.Concat(Enumerable.Repeat("🚀", 63)) + "xyz" : new string('a', 255);
        byte[] original = new byte[4101];
        new Random(142).NextBytes(original);
        await fixture.UploadAsync(name, original);
        var uploaded = Assert.Single((await fixture.Files.ListAsync(fixture.Volume)).Files);
        Assert.Equal(name, uploaded.Name);
        Assert.Matches("^upload-[a-f0-9]{32}$", uploaded.ChunkObjectId);
        await fixture.RemountAsync();
        Assert.Equal(original, await fixture.ReadAsync(name));

        byte[] update = [41, 42, 43, 44];
        var patched = await fixture.Files.PatchRangeAsync(fixture.Volume, name, 4094,
            new MemoryStream(update), update.Length, expectedEntryId: uploaded.EntryId);
        Assert.Equal(uploaded.EntryId, patched.EntryId);
        Assert.Matches("^patch-[a-f0-9]{32}$", patched.ChunkObjectId);
        Assert.NotEqual(uploaded.ChunkObjectId, patched.ChunkObjectId);
        update.CopyTo(original, 4094);
        await fixture.RemountAsync();
        Assert.Equal(original, await fixture.ReadAsync(name));

        string emptyName = emoji ? string.Concat(Enumerable.Repeat("🚀", 63)) + "abc" : new string('b', 255);
        if (emoji) emptyName = string.Concat(Enumerable.Repeat("🚀", 63)) + "abc";
        var empty = await fixture.Files.PatchRangeAsync(fixture.Volume, emptyName, 0,
            Stream.Null, 0);
        Assert.Equal(emptyName, empty.Name);
        Assert.Matches("^patch-[a-f0-9]{32}$", empty.ChunkObjectId);
        await fixture.RemountAsync();
        Assert.Empty(await fixture.ReadAsync(emptyName));
    }


    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task GuardedPatch_RejectsShortenedFile_ButAllowsConcurrentGrowth(bool chunked)
    {
        await using var fixture = await Fixture.CreateAsync(chunked, encrypted: false);
        const string name = "tail.bin";
        await fixture.UploadAsync(name, [1, 2, 3, 4]);
        var builder = WebApplication.CreateBuilder();
        builder.Configuration["AllowedHosts"] = "127.0.0.1";
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddSingleton(fixture.Files);
        await using var app = builder.Build();
        app.MapPatch("/api/v1/files/{volumeName}/{*filePath}",
            (string volumeName, string filePath, long? offset, HttpContext ctx, FileService fs) =>
                ApiEndpoints.ApplyFilePatchAsync(volumeName, filePath, offset, ctx, fs));
        await app.StartAsync();
        using var http = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { BaseAddress = new Uri(app.Urls.Single()) };
        var client = new CistaNAS.Client.Api.CistaNasApiClient(http);

        await fixture.UploadAsync(name, [1, 2]);
        var single = await Assert.ThrowsAsync<HttpRequestException>(() =>
            CistaNAS.Client.Api.CistaNasApiClientFiles.PatchFileRangeAsync(client, fixture.Volume, name, 3, [99], minimumExistingLength: 4));
        Assert.Equal(HttpStatusCode.PreconditionFailed, single.StatusCode);
        var batch = await Assert.ThrowsAsync<HttpRequestException>(() =>
            CistaNAS.Client.Api.CistaNasApiClientFiles.PatchFileBatchAsync(client, fixture.Volume, name,
                [(0, new byte[] { 97 }), (3, new byte[] { 99 })], minimumExistingLength: 4));
        Assert.Equal(HttpStatusCode.PreconditionFailed, batch.StatusCode);
        Assert.Equal(new byte[] { 1, 2 }, await fixture.ReadAsync(name));

        await CistaNAS.Client.Api.CistaNasApiClientFiles.PatchFileRangeAsync(client, fixture.Volume, name, 2, [3, 4, 5], minimumExistingLength: 2);
        await CistaNAS.Client.Api.CistaNasApiClientFiles.PatchFileBatchAsync(client, fixture.Volume, name,
            [(0, new byte[] { 8 }), (2, new byte[] { 9 })], minimumExistingLength: 2);
        await fixture.RemountAsync();
        Assert.Equal(new byte[] { 8, 2, 9, 4, 5 }, await fixture.ReadAsync(name));
        // Both handles observed EOF=5 before either save. At most one can
        // publish; resetting the caller to current EOF makes retry safe.
        var observed = Assert.Single((await fixture.Files.ListAsync(fixture.Volume)).Files);
        async Task<bool> TryAppend(byte value, bool batch, long length)
        {
            try
            {
                if (batch)
                    await CistaNAS.Client.Api.CistaNasApiClientFiles.PatchFileBatchAsync(client, fixture.Volume, name,
                        [(length, new byte[] { value })], expectedEntryId: observed.EntryId, expectedExistingLength: length);
                else
                    await CistaNAS.Client.Api.CistaNasApiClientFiles.PatchFileRangeAsync(client, fixture.Volume, name,
                        length, [value], expectedEntryId: observed.EntryId, expectedExistingLength: length);
                return true;
            }
            catch (HttpRequestException ex) when (ex.StatusCode == HttpStatusCode.PreconditionFailed) { return false; }
        }

        bool[] accepted = await Task.WhenAll(TryAppend(11, false, 5), TryAppend(22, true, 5));
        Assert.Single(accepted.Where(x => x));
        byte winner = accepted[0] ? (byte)11 : (byte)22;
        byte loser = accepted[0] ? (byte)22 : (byte)11;
        Assert.Equal(new byte[] { 8, 2, 9, 4, 5, winner }, await fixture.ReadAsync(name));
        Assert.False(await TryAppend(winner, !accepted[0], 5));
        Assert.True(await TryAppend(loser, accepted[0], 6));
        await fixture.RemountAsync();
        Assert.Equal(new byte[] { 8, 2, 9, 4, 5, winner, loser }, await fixture.ReadAsync(name));
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task AtomicMoveTransfersSourceIdentityAndRejectsStaleWriters(bool chunked, bool encrypted)
    {
        await using var fixture = await Fixture.CreateAsync(chunked, encrypted);
        byte[] old = Enumerable.Repeat((byte)0x77, 8300).ToArray();
        byte[] replacement = Enumerable.Range(0, 4097).Select(i => (byte)(i % 251)).ToArray();
        await fixture.UploadAsync("report.tmp", replacement);
        await fixture.UploadAsync("report.bin", old);
        var before = (await fixture.Files.ListAsync(fixture.Volume)).Files.ToDictionary(f => f.Name);
        var staged = before["report.tmp"];
        var prior = before["report.bin"];

        await Assert.ThrowsAsync<FileMoveCollisionException>(() => fixture.Files.MoveFileAsync(
            fixture.Volume, staged.Name, prior.Name, false, staged.EntryId, prior.EntryId, default));
        await Assert.ThrowsAsync<FileVersionConflictException>(() => fixture.Files.MoveFileAsync(
            fixture.Volume, staged.Name, prior.Name, true, staged.EntryId, Guid.Empty, default));
        Assert.Equal(old, await fixture.ReadAsync(prior.Name));
        Assert.Equal(replacement, await fixture.ReadAsync(staged.Name));

        using var canceled = new CancellationTokenSource();
        canceled.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => fixture.Files.MoveFileAsync(
            fixture.Volume, staged.Name, prior.Name, true, staged.EntryId, prior.EntryId, canceled.Token));
        Assert.Equal(old, await fixture.ReadAsync(prior.Name));

        await fixture.Files.MoveFileAsync(fixture.Volume, staged.Name, prior.Name, true,
            staged.EntryId, prior.EntryId, default);
        await fixture.RemountAsync();
        var moved = Assert.Single((await fixture.Files.ListAsync(fixture.Volume)).Files);
        Assert.Equal(prior.Name, moved.Name);
        Assert.Equal(staged.EntryId, moved.EntryId);
        Assert.Equal(staged.ContentId, moved.ContentId);
        Assert.Equal(replacement, await fixture.ReadAsync(prior.Name));

        await Assert.ThrowsAsync<FileVersionConflictException>(() => fixture.Files.PatchRangeAsync(
            fixture.Volume, prior.Name, 0, new MemoryStream(new byte[] { 99 }), 1, expectedEntryId: prior.EntryId));
        await Assert.ThrowsAsync<FileVersionConflictException>(() => fixture.Files.UploadAsync(
            fixture.Volume, prior.Name, new MemoryStream(old), old.Length, expectedEntryId: prior.EntryId));
        await Assert.ThrowsAsync<FileVersionConflictException>(() => fixture.Files.PatchBatchAsync(
            fixture.Volume, staged.Name, [new(0, 1), new(2, 1)], new MemoryStream(new byte[] { 99, 99 }),
            2, default, staged.EntryId));
        Assert.Equal(replacement, await fixture.ReadAsync(prior.Name));
        Assert.Single((await fixture.Files.ListAsync(fixture.Volume)).Files);

        await fixture.Files.PatchRangeAsync(fixture.Volume, prior.Name, 1,
            new MemoryStream(new byte[] { 10 }), 1, expectedEntryId: staged.EntryId);
        await fixture.Files.PatchRangeAsync(fixture.Volume, prior.Name, 3,
            new MemoryStream(new byte[] { 20 }), 1, expectedEntryId: staged.EntryId);
        replacement[1] = 10; replacement[3] = 20;
        Assert.Equal(staged.EntryId, Assert.Single((await fixture.Files.ListAsync(fixture.Volume)).Files).EntryId);
        Assert.Equal(replacement, await fixture.ReadAsync(prior.Name));

        await fixture.UploadAsync(staged.Name, old);
        Assert.Equal(old, await fixture.ReadAsync(staged.Name));
        Assert.Equal(replacement, await fixture.ReadAsync(prior.Name));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AtomicMoveOfEmptyFileAndDistinctDirectoryPrefix(bool chunked)
    {
        await using var fixture = await Fixture.CreateAsync(chunked, false);
        await fixture.UploadAsync("empty.tmp", []);
        await fixture.UploadAsync("target.bin", [1, 2, 3]);
        await fixture.UploadAsync("folder/child.bin", [4]);
        var entries = (await fixture.Files.ListAsync(fixture.Volume)).Files.ToDictionary(f => f.Name);
        await Assert.ThrowsAsync<FileMoveCollisionException>(() => fixture.Files.MoveFileAsync(
            fixture.Volume, "empty.tmp", "folder", false, entries["empty.tmp"].EntryId, Guid.Empty, default));
        await fixture.Files.MoveFileAsync(fixture.Volume, "empty.tmp", "target.bin", true,
            entries["empty.tmp"].EntryId, entries["target.bin"].EntryId, default);
        await fixture.RemountAsync();
        Assert.Empty(await fixture.ReadAsync("target.bin"));
        Assert.Equal(new byte[] { 4 }, await fixture.ReadAsync("folder/child.bin"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AtomicFileMoveRejectsNonEmptyDirectoryMarkerWithoutChangingEitherPath(bool chunked)
    {
        await using var fixture = await Fixture.CreateAsync(chunked, false);
        await fixture.UploadAsync("folder", []);
        await fixture.UploadAsync("folder/nested/child.bin", [1, 2, 3]);
        await fixture.UploadAsync("target", [4, 5]);
        await fixture.UploadAsync("folder-sibling", [6]);

        var before = (await fixture.Files.ListAsync(fixture.Volume)).Files.ToDictionary(f => f.Name);
        await Assert.ThrowsAsync<FileServiceException>(() => fixture.Files.MoveFileAsync(
            fixture.Volume, "folder", "target-new", false, before["folder"].EntryId, Guid.Empty, default));
        await Assert.ThrowsAsync<FileServiceException>(() => fixture.Files.MoveFileAsync(
            fixture.Volume, "folder", "target", true, before["folder"].EntryId, before["target"].EntryId, default));

        await fixture.RemountAsync();
        var after = (await fixture.Files.ListAsync(fixture.Volume)).Files.ToDictionary(f => f.Name);
        Assert.Equal(before.Keys.Order(), after.Keys.Order());
        foreach (var (name, original) in before)
            Assert.Equal(original.EntryId, after[name].EntryId);
        Assert.Empty(await fixture.ReadAsync("folder"));
        Assert.Equal(new byte[] { 1, 2, 3 }, await fixture.ReadAsync("folder/nested/child.bin"));
        Assert.Equal(new byte[] { 4, 5 }, await fixture.ReadAsync("target"));

        // A similar prefix is not a descendant and does not block a file rename.
        await fixture.Files.MoveFileAsync(fixture.Volume, "folder-sibling", "folder-sibling-renamed",
            false, before["folder-sibling"].EntryId, Guid.Empty, default);
        Assert.Equal(new byte[] { 6 }, await fixture.ReadAsync("folder-sibling-renamed"));
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task AtomicMoveKeepsOneCompleteVersionWhenPublicationFails(bool chunked, bool failAfterPublish)
    {
        await using var fixture = await Fixture.CreateAsync(chunked, false);
        byte[] old = [1, 2, 3, 4, 5];
        byte[] next = [6, 7];
        await fixture.UploadAsync("stage.tmp", next);
        await fixture.UploadAsync("original.bin", old);
        var entries = (await fixture.Files.ListAsync(fixture.Volume)).Files.ToDictionary(f => f.Name);

        fixture.Storage.FailCatalogWrites = !failAfterPublish;
        fixture.Storage.AfterCatalogWrite = failAfterPublish
            ? () => Task.FromException(new IOException("Simulated lost response after catalog publication"))
            : null;
        try
        {
            await Assert.ThrowsAsync<IOException>(() => fixture.Files.MoveFileAsync(fixture.Volume,
                "stage.tmp", "original.bin", true, entries["stage.tmp"].EntryId, entries["original.bin"].EntryId, default));
        }
        finally
        {
            fixture.Storage.FailCatalogWrites = false;
            fixture.Storage.AfterCatalogWrite = null;
        }

        await fixture.RemountAsync();
        Assert.Equal(failAfterPublish ? next : old, await fixture.ReadAsync("original.bin"));
        if (failAfterPublish)
            Assert.Single((await fixture.Files.ListAsync(fixture.Volume)).Files);
        else
            Assert.Equal(next, await fixture.ReadAsync("stage.tmp"));
    }

    [Fact]
    public async Task AtomicBatch_ActualHttpHandlerAcceptsValidAndRejectsPartialAndKeepsLegacyPatch()
    {
        await using var fixture = await Fixture.CreateAsync(chunked: false, encrypted: false);
        const string name = "wire.bin";
        await fixture.UploadAsync(name, new byte[] { 7, 7, 7, 7, 7 });
        var builder = WebApplication.CreateBuilder();
        builder.Configuration["AllowedHosts"] = "127.0.0.1";
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddSingleton(fixture.Files);
        await using var app = builder.Build();
        // Only the production handler is exposed here, on an ephemeral local
        // test listener and disposable data. Production keeps volume authorization.
        app.MapPatch("/api/v1/files/{volumeName}/{*filePath}",
            (string volumeName, string filePath, long? offset, HttpContext ctx, FileService fs) =>
                ApiEndpoints.ApplyFilePatchAsync(volumeName, filePath, offset, ctx, fs));
        await app.StartAsync();
        using var http = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { BaseAddress = new Uri(app.Urls.Single()) };
        var client = new CistaNAS.Client.Api.CistaNasApiClient(http);

        byte[] incomplete = FilePatchBatch.EncodeHeader([new(0, 1), new(3, 1)]).Concat(new byte[] { 1 }).ToArray();
        using var malformed = new ByteArrayContent(incomplete);
        malformed.Headers.ContentType = new MediaTypeHeaderValue(FilePatchBatch.MediaType);
        using var response = await http.PatchAsync($"/api/v1/files/{fixture.Volume}/{name}", malformed);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("patch batch", await response.Content.ReadAsStringAsync(), StringComparison.OrdinalIgnoreCase);
        Assert.Equal(new byte[] { 7, 7, 7, 7, 7 }, await fixture.ReadAsync(name));

        await CistaNAS.Client.Api.CistaNasApiClientFiles.PatchFileBatchAsync(client, fixture.Volume, name,
            [(0, new byte[] { 1 }), (3, new byte[] { 2 })]);
        Assert.Equal(new byte[] { 1, 7, 7, 2, 7 }, await fixture.ReadAsync(name));
        await CistaNAS.Client.Api.CistaNasApiClientFiles.PatchFileRangeAsync(client, fixture.Volume, name, 4,
            new byte[] { 3 });
        Assert.Equal(new byte[] { 1, 7, 7, 2, 3 }, await fixture.ReadAsync(name));
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task AtomicBatch_TruncatedSecondRangePreservesOriginal_AcrossRemount(bool chunked, bool encrypted)
    {
        await using var fixture = await Fixture.CreateAsync(chunked, encrypted);
        const string name = "batch.bin";
        byte[] original = Enumerable.Range(0, 8300).Select(i => (byte)(i % 251)).ToArray();
        await fixture.UploadAsync(name, original);
        FilePatchRange[] ranges = [new(4094, 5), new(8310, 3)];
        byte[] payload = [1, 2, 3, 4, 5, 26, 27, 28];
        var prior = Assert.Single((await fixture.Files.ListAsync(fixture.Volume)).Files);

        // The first update crosses a chunk boundary; EOF occurs only after it
        // and part of the second update reached the server's staging path.
        await Assert.ThrowsAsync<FileServiceException>(() => fixture.Files.PatchBatchAsync(
            fixture.Volume, name, ranges, new MemoryStream(payload[..^1]), payload.Length, default));
        Assert.Equal(prior.ContentId, Assert.Single((await fixture.Files.ListAsync(fixture.Volume)).Files).ContentId);
        Assert.Equal(original, await fixture.ReadAsync(name));
        await fixture.RemountAsync();
        Assert.Equal(original, await fixture.ReadAsync(name));

        await fixture.Files.PatchBatchAsync(fixture.Volume, name, ranges, new MemoryStream(payload), payload.Length, default);
        var expected = new byte[8313];
        original.CopyTo(expected, 0);
        payload[..5].CopyTo(expected, 4094);
        payload[5..].CopyTo(expected, 8310);
        await fixture.RemountAsync();
        Assert.Equal(expected, await fixture.ReadAsync(name));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RepeatedLocalPatches_ReuseFreeExtents_AndBoundPhysicalSize(bool encrypted)
    {
        await using var fixture = await Fixture.CreateAsync(false, encrypted, PatchChunkSize(32 * 1024));
        byte[] expected = Enumerable.Repeat((byte)0xA5, 512 * 1024).ToArray();
        await fixture.UploadAsync("large.bin", expected);
        for (int i = 0; i < 8; i++)
        {
            expected[100 + i] = (byte)i;
            await fixture.Files.PatchRangeAsync(fixture.Volume, "large.bin", 100 + i,
                new MemoryStream(new[] { (byte)i }), 1);
            if (!fixture.IsChunked)
                Assert.True(fixture.PhysicalLength <= 2L * expected.Length);
        }
        Assert.Equal(expected, await fixture.ReadAsync("large.bin"));
        await fixture.RemountAsync();
        Assert.Equal(expected, await fixture.ReadAsync("large.bin"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DeleteLocalFiles_ReclaimsTail_WithoutTruncatingNeighbor(bool encrypted)
    {
        await using var fixture = await Fixture.CreateAsync(false, encrypted);
        await fixture.UploadAsync("first.bin", new byte[4096]);
        byte[] neighbor = Enumerable.Repeat((byte)0xDA, 8192).ToArray();
        await fixture.UploadAsync("neighbor.bin", neighbor);
        await fixture.Files.DeleteAsync(fixture.Volume, "first.bin");
        Assert.Equal(neighbor, await fixture.ReadAsync("neighbor.bin"));
        await fixture.Files.DeleteAsync(fixture.Volume, "neighbor.bin");
        if (!fixture.IsChunked)
            Assert.Equal(0, fixture.PhysicalLength);
        await fixture.UploadAsync("recreated.bin", neighbor);
        if (!fixture.IsChunked)
            Assert.Equal(neighbor.Length, fixture.PhysicalLength);
        Assert.Equal(neighbor, await fixture.ReadAsync("recreated.bin"));
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task FailedWriteIntoFreeExtent_DoesNotTruncateLiveFiles(bool encrypted, bool cancel)
    {
        await using var fixture = await Fixture.CreateAsync(false, encrypted);
        await fixture.UploadAsync("hole.bin", new byte[32768]);
        byte[] neighbor = Enumerable.Repeat((byte)0xDA, 8192).ToArray();
        await fixture.UploadAsync("neighbor.bin", neighbor);
        await fixture.Files.DeleteAsync(fixture.Volume, "hole.bin");
        using var cancellation = new CancellationTokenSource();
        if (cancel)
        {
            using var interrupted = new CancelAfterReadStream(new byte[12000], cancellation);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => fixture.Files.UploadAsync(
                fixture.Volume, "failed.bin", interrupted, 12000, cancellation.Token));
        }
        else
        {
            using var interrupted = new InterruptedStream(new byte[12000]);
            await Assert.ThrowsAsync<IOException>(() => fixture.Files.UploadAsync(
                fixture.Volume, "failed.bin", interrupted, 12000));
        }
        Assert.Equal(neighbor, await fixture.ReadAsync("neighbor.bin"));
        await fixture.RemountAsync();
        Assert.Equal(neighbor, await fixture.ReadAsync("neighbor.bin"));
        await fixture.UploadAsync("replacement.bin", new byte[16000]);
        if (!fixture.IsChunked)
            Assert.True(fixture.PhysicalLength <= 40960);
        Assert.Equal(neighbor, await fixture.ReadAsync("neighbor.bin"));
    }

    [Theory]
    [Trait("Category", "Performance")]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LargeLocalPartialUpdates_ReportCost_AndKeepStorageBounded(bool encrypted)
    {
        await using var fixture = await Fixture.CreateAsync(false, encrypted, PatchChunkSize(256 * 1024));
        byte[] expected = Enumerable.Repeat((byte)0xA5, 16 * 1024 * 1024).ToArray();
        await fixture.UploadAsync("large.bin", expected);
        var timer = System.Diagnostics.Stopwatch.StartNew();
        for (int i = 0; i < 4; i++)
        {
            int offset = i * (expected.Length / 4);
            expected[offset] = (byte)i;
            await fixture.Files.PatchRangeAsync(fixture.Volume, "large.bin", offset,
                new MemoryStream(new[] { (byte)i }), 1);
        }
        timer.Stop();
        output.WriteLine($"Encrypted={encrypted}; FileBytes={expected.Length}; Patches=4; ElapsedMs={timer.ElapsedMilliseconds}; PhysicalBytes={(fixture.IsChunked ? -1 : fixture.PhysicalLength)}");
        if (!fixture.IsChunked)
            Assert.True(fixture.PhysicalLength <= 2L * expected.Length);
        Assert.Equal(expected, await fixture.ReadAsync("large.bin"));
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task PatchBeyondEof_ZeroFillsGap_AndPreservesNeighbor(bool chunked, bool encrypted)
    {
        await using var fixture = await Fixture.CreateAsync(chunked, encrypted);
        byte[] original = Enumerable.Repeat((byte)0x41, 100).ToArray();
        byte[] secret = Enumerable.Repeat((byte)0xD7, 12000).ToArray();
        await fixture.UploadAsync("public.bin", original);
        await fixture.UploadAsync("private.bin", secret);

        byte[] patch = [1, 2, 3];
        await fixture.Files.PatchRangeAsync(fixture.Volume, "public.bin", 9000,
            new MemoryStream(patch), patch.Length);

        byte[] expected = new byte[9003];
        original.CopyTo(expected, 0);
        patch.CopyTo(expected, 9000);
        Assert.Equal(expected, await fixture.ReadAsync("public.bin"));
        Assert.Equal(secret, await fixture.ReadAsync("private.bin"));
        await fixture.RemountAsync();
        Assert.Equal(expected, await fixture.ReadAsync("public.bin"));
        Assert.Equal(secret, await fixture.ReadAsync("private.bin"));
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task IncompleteOverwrite_IsRejected_AndPreservesOriginal(bool chunked, bool encrypted)
    {
        await using var fixture = await Fixture.CreateAsync(chunked, encrypted);
        byte[] original = Enumerable.Repeat((byte)0xA5, 20000).ToArray();
        await fixture.UploadAsync("keep.bin", original);
        byte[] catalog = (await fixture.Storage.ReadAsync($"{fixture.Volume}/catalog.json"))!;

        await Assert.ThrowsAsync<FileServiceException>(() => fixture.Files.UploadAsync(
            fixture.Volume, "keep.bin", new MemoryStream(new byte[10000]), 15000));

        Assert.Equal(catalog, await fixture.Storage.ReadAsync($"{fixture.Volume}/catalog.json"));
        Assert.Equal(original, await fixture.ReadAsync("keep.bin"));
        await fixture.RemountAsync();
        Assert.Equal(original, await fixture.ReadAsync("keep.bin"));
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task IncompletePatch_IsRejected_AndPreservesOriginal(bool chunked, bool encrypted)
    {
        await using var fixture = await Fixture.CreateAsync(chunked, encrypted);
        byte[] original = Enumerable.Repeat((byte)0xA5, 20000).ToArray();
        await fixture.UploadAsync("keep.bin", original);
        await Assert.ThrowsAsync<FileServiceException>(() => fixture.Files.PatchRangeAsync(
            fixture.Volume, "keep.bin", 20, new MemoryStream(new byte[100]), 200));
        Assert.Equal(original, await fixture.ReadAsync("keep.bin"));
        await fixture.RemountAsync();
        Assert.Equal(original, await fixture.ReadAsync("keep.bin"));
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task InterruptedWrite_PreservesOriginal(bool patch, bool encrypted)
    {
        await using var fixture = await Fixture.CreateAsync(false, encrypted);
        byte[] original = Enumerable.Repeat((byte)0xB6, 20000).ToArray();
        await fixture.UploadAsync("keep.bin", original);
        using var interrupted = new InterruptedStream(new byte[10000]);
        await Assert.ThrowsAsync<IOException>(() => patch
            ? fixture.Files.PatchRangeAsync(fixture.Volume, "keep.bin", 30, interrupted, 10000)
            : fixture.Files.UploadAsync(fixture.Volume, "keep.bin", interrupted, 10000));
        Assert.Equal(original, await fixture.ReadAsync("keep.bin"));
        await fixture.RemountAsync();
        Assert.Equal(original, await fixture.ReadAsync("keep.bin"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CatalogSaveFailure_PreservesOriginal(bool patch)
    {
        await using var fixture = await Fixture.CreateAsync(false, true);
        byte[] original = Enumerable.Repeat((byte)0xB6, 20000).ToArray();
        await fixture.UploadAsync("keep.bin", original);
        fixture.Storage.FailCatalogWrites = true;
        using var content = new MemoryStream(new byte[10000]);
        await Assert.ThrowsAsync<IOException>(() => patch
            ? fixture.Files.PatchRangeAsync(fixture.Volume, "keep.bin", 30, content, 10000)
            : fixture.Files.UploadAsync(fixture.Volume, "keep.bin", content, 10000));
        fixture.Storage.FailCatalogWrites = false;
        Assert.Equal(original, await fixture.ReadAsync("keep.bin"));
        await fixture.RemountAsync();
        Assert.Equal(original, await fixture.ReadAsync("keep.bin"));
    }

    [Fact]
    public async Task CatalogResponseLoss_PreservesPublishedChunkGeneration()
    {
        await using var fixture = await Fixture.CreateAsync(true, false);
        await fixture.UploadAsync("keep.bin", [1, 2, 3]);
        byte[] replacement = Enumerable.Range(0, 9000).Select(i => (byte)(i % 251)).ToArray();

        // ストレージ側ではカタログの置換を完了したが、呼び出し側には
        // 応答喪失として例外を返す。
        fixture.Storage.AfterCatalogWrite = () =>
            Task.FromException(new IOException("simulated catalog response loss"));
        try
        {
            await Assert.ThrowsAsync<IOException>(() => fixture.Files.UploadAsync(
                fixture.Volume, "keep.bin", new MemoryStream(replacement), replacement.Length));
        }
        finally
        {
            fixture.Storage.AfterCatalogWrite = null;
        }

        // 新カタログを参照中の新世代を回収してはいけない。
        Assert.Equal(replacement, await fixture.ReadAsync("keep.bin"));
        await fixture.RemountAsync();
        Assert.Equal(replacement, await fixture.ReadAsync("keep.bin"));
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task CanceledWrite_PreservesOriginal(bool patch, bool encrypted)
    {
        await using var fixture = await Fixture.CreateAsync(false, encrypted);
        byte[] original = Enumerable.Repeat((byte)0xB6, 20000).ToArray();
        await fixture.UploadAsync("keep.bin", original);
        using var cancellation = new CancellationTokenSource();
        using var content = new CancelAfterReadStream(new byte[10000], cancellation);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => patch
            ? fixture.Files.PatchRangeAsync(fixture.Volume, "keep.bin", 30, content, 10000, cancellation.Token)
            : fixture.Files.UploadAsync(fixture.Volume, "keep.bin", content, 10000, cancellation.Token));
        Assert.Equal(original, await fixture.ReadAsync("keep.bin"));
        await fixture.RemountAsync();
        Assert.Equal(original, await fixture.ReadAsync("keep.bin"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task FragmentedUpload_UsesFullSizedChunks_AndSupportsSparsePatch(bool encrypted)
    {
        await using var fixture = await Fixture.CreateAsync(true, encrypted);
        byte[] original = Enumerable.Range(0, 9000).Select(i => (byte)(i % 251)).ToArray();
        using var fragmented = new FragmentedStream(original);
        var meta = await fixture.Files.UploadAsync(fixture.Volume, "fragments.bin", fragmented, original.Length);
        Assert.Equal(new[] { 4096, 4096, 808 }, meta.ChunkSizes);
        await fixture.Files.PatchRangeAsync(fixture.Volume, "fragments.bin", 15000,
            new MemoryStream(new byte[] { 42 }), 1);
        byte[] expected = new byte[15001];
        original.CopyTo(expected, 0);
        expected[15000] = 42;
        Assert.Equal(expected, await fixture.ReadAsync("fragments.bin"));
    }

    [Fact]
    public async Task Recovery_TransientListingFailure_PreservesCatalogAndJournal()
    {
        await using var fixture = await Fixture.CreateAsync(true, false);
        byte[] original = [1, 2, 3];
        await fixture.UploadAsync("keep.bin", original);
        var journal = new JournalService(fixture.Storage);
        await journal.RecordAsync(fixture.Volume, new JournalEntry { Operation = JournalOp.WriteFile, Path = "unfinished.bin" });
        byte[] catalog = (await fixture.Storage.ReadAsync($"{fixture.Volume}/catalog.json"))!;
        fixture.Storage.FailChunkListing = true;
        await Assert.ThrowsAsync<IOException>(() => fixture.Files.RecoverAsync(fixture.Volume));
        fixture.Storage.FailChunkListing = false;
        Assert.Equal(catalog, await fixture.Storage.ReadAsync($"{fixture.Volume}/catalog.json"));
        Assert.True(await journal.HasPendingAsync(fixture.Volume));
        await fixture.Files.RecoverAsync(fixture.Volume);
        Assert.Equal(original, await fixture.ReadAsync("keep.bin"));
        Assert.False(await journal.HasPendingAsync(fixture.Volume));
    }

    [Fact]
    public async Task Recovery_MissingChunk_QuarantinesCatalogEntry()
    {
        await using var fixture = await Fixture.CreateAsync(true, false);
        await fixture.UploadAsync("damaged.bin", new byte[9000]);
        var metadata = Assert.Single((await fixture.Files.ListAsync(fixture.Volume)).Files);
        string objectId = Assert.IsType<string>(metadata.ChunkObjectId);

        await fixture.Storage.DeleteAsync($"{fixture.Volume}/chunks/{objectId}/00001");
        var journal = new JournalService(fixture.Storage);
        await journal.RecordAsync(fixture.Volume, new JournalEntry
        {
            Operation = JournalOp.WriteFile,
            Path = "damaged.bin",
        });

        await fixture.Files.RecoverAsync(fixture.Volume);

        var recovered = Assert.Single((await fixture.Files.ListAsync(fixture.Volume)).Files);
        Assert.True(recovered.NeedsRepair);
        await Assert.ThrowsAsync<FileServiceException>(() =>
            fixture.Files.DownloadAsync(fixture.Volume, "damaged.bin"));
        Assert.False(await journal.HasPendingAsync(fixture.Volume));
    }

    [Fact]
    public async Task Recovery_EmptyJournal_QuarantinesMissingChunk()
    {
        await using var fixture = await Fixture.CreateAsync(true, false);
        await fixture.UploadAsync("damaged.bin", new byte[9000]);
        var metadata = Assert.Single((await fixture.Files.ListAsync(fixture.Volume)).Files);
        string objectId = Assert.IsType<string>(metadata.ChunkObjectId);

        await fixture.Storage.DeleteAsync($"{fixture.Volume}/chunks/{objectId}/00001");

        // 未コミットジャーナルが無い場合でも、整合性監査は独立して実行される。
        await fixture.Files.RecoverAsync(fixture.Volume);

        var recovered = Assert.Single((await fixture.Files.ListAsync(fixture.Volume)).Files);
        Assert.True(recovered.NeedsRepair);
        await Assert.ThrowsAsync<FileServiceException>(() =>
            fixture.Files.DownloadAsync(fixture.Volume, "damaged.bin"));
    }

    [Fact]
    public async Task Repair_RestoredChunk_ClearsNeedsRepair()
    {
        await using var fixture = await Fixture.CreateAsync(true, false);
        await fixture.UploadAsync("recoverable.bin", new byte[9000]);
        var metadata = Assert.Single((await fixture.Files.ListAsync(fixture.Volume)).Files);
        string objectId = Assert.IsType<string>(metadata.ChunkObjectId);
        string chunkPath = $"{fixture.Volume}/chunks/{objectId}/00001";
        byte[] originalChunk = (await fixture.Storage.ReadAsync(chunkPath))!;

        await fixture.Storage.DeleteAsync(chunkPath);
        await fixture.Files.RecoverAsync(fixture.Volume);
        Assert.True(Assert.Single((await fixture.Files.ListAsync(fixture.Volume)).Files).NeedsRepair);

        await fixture.Storage.WriteAsync(chunkPath, new MemoryStream(originalChunk));
        var report = await fixture.Files.RepairAsync(fixture.Volume, "recoverable.bin");

        Assert.True(report.IsHealthy);
        Assert.False(Assert.Single((await fixture.Files.ListAsync(fixture.Volume)).Files).NeedsRepair);
        Assert.Equal(9000, (await fixture.ReadAsync("recoverable.bin")).Length);
    }

    [Fact]
    public async Task MissingCatalog_IsNotTreatedAsEmptyCatalog()
    {
        await using var fixture = await Fixture.CreateAsync(true, false);
        await fixture.UploadAsync("keep.bin", [1, 2, 3]);
        Assert.NotNull(await fixture.Storage.ReadAsync($"{fixture.Volume}/catalog.json"));

        await fixture.Storage.DeleteAsync($"{fixture.Volume}/catalog.json");

        await Assert.ThrowsAsync<InvalidDataException>(() =>
            fixture.Files.UploadAsync(fixture.Volume, "new.bin", new MemoryStream([4]), 1));
        await Assert.ThrowsAsync<InvalidDataException>(() => fixture.Files.ListAsync(fixture.Volume));
        Assert.Null(await fixture.Storage.ReadAsync($"{fixture.Volume}/catalog.json"));
    }

    [Fact]
    public async Task OrphanChunkGc_DryRunReportsCandidate_AndHoldPeriodPreservesIt()
    {
        await using var fixture = await Fixture.CreateAsync(true, false);
        await fixture.UploadAsync("keep.bin", [1, 2, 3]);
        await fixture.Storage.WriteAsync(
            $"{fixture.Volume}/chunks/orphan-generation/00000", new MemoryStream([9, 9, 9]));

        var dryRun = await fixture.GarbageCollector.CollectAsync(fixture.Volume, dryRun: true);
        Assert.Contains("orphan-generation", dryRun.Candidates);
        Assert.Equal(0, dryRun.DeletedCount);

        var scheduled = await fixture.GarbageCollector.CollectAsync(fixture.Volume, dryRun: false);
        Assert.Equal(0, scheduled.DeletedCount);
        Assert.NotNull(await fixture.Storage.ReadAsync(
            $"{fixture.Volume}/chunks/orphan-generation/00000"));
    }

    [Fact]
    public async Task Delete_WithQueuedDownload_CompletesAndAllowsRecreation()
    {
        await using var fixture = await Fixture.CreateAsync(false, false);
        await fixture.UploadAsync("victim.bin", new byte[] { 1, 2, 3 });
        var catalogSaved = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var finishDelete = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        fixture.Storage.AfterCatalogWrite = async () =>
        {
            catalogSaved.SetResult();
            await finishDelete.Task;
        };

        Task deletion = fixture.Files.DeleteAsync(fixture.Volume, "victim.bin");
        try
        {
            await catalogSaved.Task.WaitAsync(TimeSpan.FromSeconds(5));
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            var download = fixture.Files.DownloadAsync(fixture.Volume, "victim.bin", timeout.Token);
            Assert.False(download.IsCompleted);
            finishDelete.SetResult();
            await deletion.WaitAsync(TimeSpan.FromSeconds(5));
            await Assert.ThrowsAsync<FileServiceException>(() => download.WaitAsync(TimeSpan.FromSeconds(5)));
        }
        finally
        {
            finishDelete.TrySetResult();
            fixture.Storage.AfterCatalogWrite = null;
            await deletion.WaitAsync(TimeSpan.FromSeconds(5));
        }

        byte[] recreated = [4, 5, 6];
        await fixture.UploadAsync("victim.bin", recreated);
        Assert.Equal(recreated, await fixture.ReadAsync("victim.bin"));
    }

    private sealed class InterruptedStream(byte[] data) : MemoryStream(data)
    {
        private bool _read;
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_read) throw new IOException("Simulated disconnection");
            _read = true;
            return base.ReadAsync(buffer[..Math.Min(buffer.Length, 100)], cancellationToken);
        }
    }

    private sealed class FragmentedStream(byte[] data) : MemoryStream(data)
    {
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            => base.ReadAsync(buffer[..Math.Min(buffer.Length, 137)], cancellationToken);
    }

    private sealed class CancelAfterReadStream(byte[] data, CancellationTokenSource cancellation) : MemoryStream(data)
    {
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            int read = await base.ReadAsync(buffer[..Math.Min(buffer.Length, 100)], cancellationToken);
            cancellation.Cancel();
            return read;
        }
    }

    private sealed class FaultStorage(IStorageProvider inner) : IStorageProvider
    {
        public bool FailCatalogWrites { get; set; }
        public bool FailChunkListing { get; set; }
        public Func<Task>? AfterCatalogWrite { get; set; }
        public Task<byte[]?> ReadAsync(string path, CancellationToken ct = default) => inner.ReadAsync(path, ct);
        public Task WriteAsync(string path, Stream content, CancellationToken ct = default) => inner.WriteAsync(path, content, ct);
        public async Task WriteAtomicAsync(string path, Stream content, CancellationToken ct = default)
        {
            if (FailCatalogWrites && path.EndsWith("/catalog.json"))
                throw new IOException("Simulated catalog save failure");
            await inner.WriteAtomicAsync(path, content, ct);
            if (path.EndsWith("/catalog.json") && AfterCatalogWrite is { } afterWrite)
                await afterWrite();
        }
        public Task DeleteAsync(string path, CancellationToken ct = default) => inner.DeleteAsync(path, ct);
        public Task<bool> ExistsAsync(string path, CancellationToken ct = default) => inner.ExistsAsync(path, ct);
        public Task<IReadOnlyList<string>> ListAsync(string? prefix = null, CancellationToken ct = default)
            => FailChunkListing && prefix?.Contains("/chunks/") == true
                ? Task.FromException<IReadOnlyList<string>>(new IOException("Simulated storage outage"))
                : inner.ListAsync(prefix, ct);
        public Task<IDisposable> AcquireLockAsync(string path, CancellationToken ct = default) => inner.AcquireLockAsync(path, ct);
        public void RemoveLock(string path) => inner.RemoveLock(path);
    }

    // PRs still patch multi-chunk files. Keep the 4 KiB stress profile on push and locally.
    private static int PatchChunkSize(int prSize) =>
        Environment.GetEnvironmentVariable("CISTANAS_PR_PATCH_TESTS") == "1" ? prSize : 4096;

    private sealed class Fixture : IAsyncDisposable
    {
        private readonly IServiceProvider _services;
        private readonly string _root;
        private readonly VolumeService _volumes;
        public string Volume { get; } = "integrity-" + Guid.NewGuid().ToString("N");
        public FileService Files { get; }
        public FaultStorage Storage { get; }
        public ChunkGarbageCollector GarbageCollector
            => new(_volumes, new JournalService(Storage), Storage,
                new S3ChunkStore(Storage),
                _services.GetRequiredService<IOptions<CistaNasOptions>>());
        public bool IsChunked => _volumes.IsChunkMode(Volume);
        public long PhysicalLength => new FileInfo(Path.Combine(_root, Volume, "volume.dat")).Length;

        private Fixture(bool chunked, int chunkSize)
        {
            (_services, _root) = TestHelper.BuildTestServices(new VolumeOptions
            {
                ChunkStorage = chunked ? "auto" : "local", ServerChunkSize = chunkSize, SectorSize = 512,
                KdfIterations = 10000, KdfMemoryKiB = 8192, KdfTimeCost = 1, KdfParallelism = 1,
            }, new StorageOptions { Provider = chunked ? "s3" : "local" });
            _volumes = _services.GetRequiredService<VolumeService>();
            Storage = new FaultStorage(_services.GetRequiredService<IStorageProvider>());
            Files = new FileService(_volumes, new JournalService(Storage), Storage, new S3ChunkStore(Storage));
        }

        public static async Task<Fixture> CreateAsync(bool chunked, bool encrypted, int chunkSize = 4096)
        {
            var fixture = new Fixture(chunked, chunkSize);
            await fixture._volumes.CreateAsync(fixture.Volume, "testuser", "testpw", encrypted);
            return fixture;
        }

        public Task UploadAsync(string name, byte[] data)
            => Files.UploadAsync(Volume, name, new MemoryStream(data), data.Length);
        public async Task<byte[]> ReadAsync(string name)
        {
            var response = await Files.DownloadAsync(Volume, name);
            await using var stream = response.Stream;
            using var result = new MemoryStream();
            await stream.CopyToAsync(result);
            return result.ToArray();
        }
        public async Task RemountAsync()
        {
            await _volumes.LockAsync(Volume, "testuser");
            await _volumes.MountAsync(Volume, "testuser", "testpw");
        }
        public async ValueTask DisposeAsync()
        {
            await _volumes.LockAsync(Volume, "testuser");
            if (_services is IAsyncDisposable disposable) await disposable.DisposeAsync();
            Directory.Delete(_root, recursive: true);
        }
    }
}
