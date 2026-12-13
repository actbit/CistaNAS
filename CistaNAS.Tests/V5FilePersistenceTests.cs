using System;
using System.IO;
using System.Security.Cryptography;
using System.Linq;
using System.Threading.Tasks;
using CistaNAS.Shared.Crypto;
using CistaNAS.Web.Models;
using CistaNAS.Web.Crypto.V5;
using CistaNAS.Web.Volume;
using CistaNAS.Web.Services;
using Microsoft.Extensions.DependencyInjection;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Threading;
using CistaNAS.FileSystem;
using CistaNasApiClient = CistaNAS.Client.Api.CistaNasApiClient;
using CistaNAS.Mobile.Core.Services;

namespace CistaNAS.Tests;

public sealed class V5FilePersistenceTests
{
    const string user = "alice", name = "review";
    internal sealed class ServiceAdapter(V5TransportService srv) : HttpMessageHandler
    {
        public bool Interrupt;
        public bool LoseFinalizeResponse;
        public int Creates;
        static HttpResponseMessage Json(object value) => new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(value) };
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage req, CancellationToken ct)
        {
            var p = req.RequestUri!.AbsolutePath;
            Assert.StartsWith("/api/v5/groups/review/", p);
            string? token = req.Headers.TryGetValues("X-CistaNAS-Write-Lease", out var leases) ? leases.Single() : null;
            if (p.EndsWith("/entries")) return Json(await srv.ListEntriesAsync(name, user));
            if (p.EndsWith("/transport-key")) return Json(await srv.GetTransportKeyAsync(name, user));
            if (p.EndsWith("/group-key-info")) return Json(await srv.GetGroupKeyInfoAsync(name, user));
            if (p.EndsWith("/files") && req.Method == HttpMethod.Post)
            {
                Creates++;
                return Json(await srv.CreateFileAsync(name, user, (await req.Content!.ReadFromJsonAsync<E2eeCreateFileRequest>())!));
            }
            if (p.EndsWith("/files")) return Json(await srv.ListFilesAsync(name, user));
            if (p.EndsWith("/move") || p.Contains("/replace/"))
            {
                var move = (await req.Content!.ReadFromJsonAsync<E2eeMoveEntryRequest>())!;
                if (p.EndsWith("/move")) await srv.MoveEntryAsync(name, user, move, ct);
                else await srv.ReplaceFileAsync(name, user, p.Split('/').Last(), move, ct);
                return Json(new { });
            }
            var id = p.Split('/')[6];
            if (p.EndsWith("/write-lease"))
            {
                if (req.Method == HttpMethod.Post) return Json(await srv.AcquireWriteLeaseAsync(name, user, id));
                await srv.ReleaseWriteLeaseAsync(name, user, id, token);
                return Json(new { });
            }
            if (req.Method == HttpMethod.Delete)
            {
                var query = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(req.RequestUri.Query);
                await srv.DeleteFileAsync(name, user, id, token, ct,
                    long.TryParse(query["expectedRevision"], out long rev) ? rev : null);
                return Json(new { });
            }
            if (p.EndsWith("/finalize"))
            {
                await srv.FinalizeFileAsync(name, user, id, (await req.Content!.ReadFromJsonAsync<E2eeFinalizeFileRequest>())!, token);
                if (LoseFinalizeResponse) throw new TaskCanceledException("Response timed out");
                return Json(new { });
            }
            int i = int.Parse(p.Split('/').Last());
            if (p.Contains("chunk-hash"))
            {
                var t = await srv.GetChunkHashAsync(name, user, id, i, ct, token);
                return Json(new { hash = t.Hash, revision = t.Revision });
            }
            if (p.Contains("chunks/") && req.Method == HttpMethod.Get)
            {
                var t = await srv.DownloadChunkAsync(name, user, id, i);
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(t.Envelope) };
            }
            if (p.Contains("chunks/") && req.Method == HttpMethod.Put)
            {
                if (Interrupt && i == 2)
                {
                    return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
                }
                var body = await req.Content!.ReadAsByteArrayAsync();
                await srv.UploadChunkAsync(name, user, id, i, new MemoryStream(body), body.Length, req.RequestUri.Query == "?replace=true", token);
                return Json(new { });
            }
            throw new InvalidOperationException(p);
        }
    }

    [Fact]
    public async Task DirectoryRevisionZeroAndLegacyDuplicatesAreHandled()
    {
        (var provider, _) = TestHelper.BuildTestServices();
        await using var lifetime = (IAsyncDisposable)provider;
        using var scope = provider.CreateScope();
        var sp = scope.ServiceProvider;
        var group = sp.GetRequiredService<GroupService>();
        var srv = sp.GetRequiredService<V5TransportService>();
        await sp.GetRequiredService<AccountService>().CreateUserAsync(user, Guid.NewGuid().ToString("N"), "user");
        await group.CreateGroupAsync(name, user);
        var vol = await srv.CreateGroupVolumeAsync(name, user, new CreateGroupE2eeVolumeRequest(name, new VolumeHeader.UserWrappedKey(), 4096));
        byte[] mk = RandomNumberGenerator.GetBytes(32);
        byte[] plain = Enumerable.Repeat((byte)65, 12288).ToArray();
        using var adapter = new ServiceAdapter(srv);
        using var http = new HttpClient(adapter) { BaseAddress = new Uri("https://local.invalid/") };
        var api = new CistaNasApiClient(http);
        using var state = new E2eeSession();
        state.StoreKey(vol.Name, mk.ToArray(), 4096);
        var mobile = new E2eeFileTransferService(api, state);
        var request = new E2eeCreateDirectoryRequest(E2eeCrypto.EncryptFilename("docs", mk), ExpectedRevision: 0);
        await srv.CreateDirectoryAsync(name, user, request);
        await Assert.ThrowsAsync<E2eeCatalogConflictException>(() => srv.CreateDirectoryAsync(name, user,
            request with { EncryptedName = E2eeCrypto.EncryptFilename("docs", mk) }));
        await Assert.ThrowsAsync<IOException>(() => mobile.UploadAsync(vol.Name, "DOCS", new MemoryStream(plain), plain.Length));
        await Assert.ThrowsAsync<ArgumentException>(() => srv.CreateDirectoryAsync(name, user, request with { ExpectedRevision = null }));
        var legacy = await sp.GetRequiredService<E2eeFileService>().CreateDirectoryAsync(vol.Name, request with { ExpectedRevision = null }, user);
        await srv.CreateDirectoryAsync(name, user, new E2eeCreateDirectoryRequest(
            E2eeCrypto.EncryptFilename("child", mk), ParentDirectoryId: legacy.DirectoryId, ExpectedRevision: (await srv.ListEntriesAsync(name, user)).Revision));
        using var fs = new E2eeFileSystem(api, vol.Name, 4096, new E2eeKeyRing(mk.ToArray()));
        var entries = await fs.ListDirectoryAsync("");
        Assert.Equal(2, entries.Count);
        var parent = Assert.Single(entries, e => e.Id == legacy.DirectoryId);
        Assert.Equal("child", Assert.Single(await fs.ListDirectoryAsync(parent.Path)).Name);
    }

    [Fact]
    public async Task DokanMoveCannotRenameAReplacementAtTheSamePath()
    {
        (var provider, _) = TestHelper.BuildTestServices();
        await using var lifetime = (IAsyncDisposable)provider;
        using var scope = provider.CreateScope();
        var sp = scope.ServiceProvider;
        var group = sp.GetRequiredService<GroupService>();
        var srv = sp.GetRequiredService<V5TransportService>();
        await sp.GetRequiredService<AccountService>().CreateUserAsync(user, Guid.NewGuid().ToString("N"), "user");
        await group.CreateGroupAsync(name, user);
        var vol = await srv.CreateGroupVolumeAsync(name, user, new CreateGroupE2eeVolumeRequest(name, new VolumeHeader.UserWrappedKey(), 4096));
        byte[] mk = RandomNumberGenerator.GetBytes(32);
        byte[] plain = Enumerable.Repeat((byte)65, 12288).ToArray();
        using var adapter = new ServiceAdapter(srv);
        using var http = new HttpClient(adapter) { BaseAddress = new Uri("https://local.invalid/") };
        var api = new CistaNasApiClient(http);
        using var state = new E2eeSession();
        state.StoreKey(vol.Name, mk.ToArray(), 4096);
        var mobile = new E2eeFileTransferService(api, state);
        await mobile.UploadAsync(vol.Name, "test.bin", new MemoryStream(plain), plain.Length);
        using var fs = new E2eeFileSystem(api, vol.Name, 4096, new E2eeKeyRing(mk.ToArray()));
        using var other = new E2eeFileSystem(api, vol.Name, 4096, new E2eeKeyRing(mk.ToArray()));
        using var dokan = new CistaNAS.Client.CistaNasE2eeDokanFileSystem(fs);
        var info = new E2eeDiffAppendTests.StubFileInfo();
        Assert.Equal(DokanNet.DokanResult.Success, dokan.CreateFile("test.bin", DokanNet.FileAccess.ReadData,
            FileShare.ReadWrite | FileShare.Delete, FileMode.Open, FileOptions.None, FileAttributes.Normal, info));
        await other.MoveAsync("test.bin", "keep.bin");
        var replacement = await mobile.UploadAsync(vol.Name, "test.bin", new MemoryStream(plain), plain.Length);
        Assert.NotEqual(DokanNet.DokanResult.Success, dokan.MoveFile("test.bin", "dest.bin", true, info));
        dokan.Cleanup("test.bin", info);
        Assert.Equal(replacement.FileId, (await other.GetEntryAsync("test.bin"))?.Id);
        Assert.Null(await other.GetEntryAsync("dest.bin"));
    }

    [Fact]
    public async Task StaleDeleteCancelledDeleteAndRetriedCreationPreserveFiles()
    {
        (var provider, _) = TestHelper.BuildTestServices();
        await using var lifetime = (IAsyncDisposable)provider;
        using var scope = provider.CreateScope();
        var sp = scope.ServiceProvider;
        var group = sp.GetRequiredService<GroupService>();
        var srv = sp.GetRequiredService<V5TransportService>();
        await sp.GetRequiredService<AccountService>().CreateUserAsync(user, Guid.NewGuid().ToString("N"), "user");
        await group.CreateGroupAsync(name, user);
        var vol = await srv.CreateGroupVolumeAsync(name, user, new CreateGroupE2eeVolumeRequest(name, new VolumeHeader.UserWrappedKey(), 4096));
        byte[] mk = RandomNumberGenerator.GetBytes(32);
        byte[] plain = Enumerable.Repeat((byte)65, 12288).ToArray();
        using var adapter = new ServiceAdapter(srv);
        using var http = new HttpClient(adapter) { BaseAddress = new Uri("https://local.invalid/") };
        var api = new CistaNasApiClient(http);
        using var state = new E2eeSession();
        state.StoreKey(vol.Name, mk.ToArray(), 4096);
        var mobile = new E2eeFileTransferService(api, state);
        var saved = await mobile.UploadAsync(vol.Name, "test.bin", new MemoryStream(plain), plain.Length);
        using var fs = new E2eeFileSystem(api, vol.Name, 4096, new E2eeKeyRing(mk.ToArray()));
        using var other = new E2eeFileSystem(api, vol.Name, 4096, new E2eeKeyRing(mk.ToArray()));
        await fs.GetEntryAsync("test.bin");
        await other.MoveAsync("test.bin", "keep.bin");
        await Assert.ThrowsAsync<FileNotFoundException>(() => fs.DeleteAsync("test.bin"));
        Assert.Equal(saved.FileId, Assert.Single(await api.ListFilesAsync(vol.Name)).FileId);

        using var dokan = new CistaNAS.Client.CistaNasE2eeDokanFileSystem(fs);
        var info = new E2eeDiffAppendTests.StubFileInfo();
        Assert.Equal(DokanNet.DokanResult.Success, dokan.CreateFile("keep.bin", DokanNet.FileAccess.ReadData,
            FileShare.ReadWrite, FileMode.Open, FileOptions.None, FileAttributes.Normal, info));
        info.DeletePending = true;
        Assert.Equal(DokanNet.DokanResult.Success, dokan.DeleteFile("keep.bin", info));
        Assert.Single(await api.ListFilesAsync(vol.Name));
        info.DeletePending = false;
        Assert.Equal(DokanNet.DokanResult.Success, dokan.DeleteFile("keep.bin", info));
        dokan.Cleanup("keep.bin", info);
        Assert.Single(await api.ListFilesAsync(vol.Name));

        var first = await fs.OpenFileAsync("new.bin", E2eeFileAccess.ReadWrite, E2eeOpenDisposition.CreateNew);
        var second = await other.OpenFileAsync("new.bin", E2eeFileAccess.ReadWrite, E2eeOpenDisposition.CreateNew);
        await first.WriteAsync(plain, 0);
        await second.WriteAsync(new byte[] { 42 }, 0);
        adapter.LoseFinalizeResponse = true;
        await first.FlushAsync();
        await first.DisposeAsync();
        adapter.LoseFinalizeResponse = false;
        await Assert.ThrowsAsync<IOException>(() => second.DisposeAsync().AsTask());
        Assert.Equal(2, adapter.Creates);
        Assert.Equal(2, (await api.ListFilesAsync(vol.Name)).Count);
        Assert.Equal(DokanNet.DokanResult.Success, dokan.CreateFile("keep.bin", DokanNet.FileAccess.ReadData,
            FileShare.ReadWrite, FileMode.Open, FileOptions.None, FileAttributes.Normal, info));
        info.DeletePending = true;
        Assert.Equal(DokanNet.DokanResult.Success, dokan.DeleteFile("keep.bin", info));
        dokan.Cleanup("keep.bin", info);
        var survivor = Assert.Single(await api.ListFilesAsync(vol.Name));
        using var output = new MemoryStream();
        await mobile.DownloadAsync(vol.Name, survivor, output);
        Assert.Equal(plain, output.ToArray());

        await Assert.ThrowsAsync<IOException>(() => mobile.UploadAsync(vol.Name, "NEW.bin", new MemoryStream(plain), plain.Length));
        Assert.Single(await api.ListFilesAsync(vol.Name));
        // Simulate duplicate names already persisted by an older client.
        var duplicate = await mobile.UploadAsync(vol.Name, "old.bin", new MemoryStream(plain), plain.Length);
        await srv.MoveEntryAsync(name, user, new E2eeMoveEntryRequest("file", duplicate.FileId,
            E2eeCrypto.EncryptFilename("new.bin", mk), ExpectedRevision: (await srv.ListEntriesAsync(name, user)).Revision));
        using var recovered = new E2eeFileSystem(api, vol.Name, 4096, new E2eeKeyRing(mk.ToArray()));
        var entries = await recovered.ListDirectoryAsync("");
        Assert.Equal(2, entries.Count);
        Assert.Contains(entries, e => e.Name == "new.bin");
        Assert.Contains(entries, e => e.Name.StartsWith("conflict-", StringComparison.Ordinal));
        Assert.Contains(entries, e => e.Id == duplicate.FileId);
        Assert.Contains(entries, e => e.Id == survivor.FileId);
    }

    [Fact]
    public async Task AppendSurvivesCachedOpenAndReplacementIsAtomic()
    {
        (var provider, _) = TestHelper.BuildTestServices();
        await using var lifetime = (IAsyncDisposable)provider;
        using var scope = provider.CreateScope();
        var sp = scope.ServiceProvider;
        var group = sp.GetRequiredService<GroupService>();
        var srv = sp.GetRequiredService<V5TransportService>();
        await sp.GetRequiredService<AccountService>().CreateUserAsync(user, Guid.NewGuid().ToString("N"), "user");
        await group.CreateGroupAsync(name, user);
        var vol = await srv.CreateGroupVolumeAsync(name, user, new CreateGroupE2eeVolumeRequest(name, new VolumeHeader.UserWrappedKey(), 4096));
        byte[] mk = RandomNumberGenerator.GetBytes(32);
        byte[] plain = Enumerable.Repeat((byte)65, 12288).ToArray();
        using var adapter = new ServiceAdapter(srv);
        using var http = new HttpClient(adapter) { BaseAddress = new Uri("https://local.invalid/") };
        var api = new CistaNasApiClient(http);
        using var state = new E2eeSession();
        state.StoreKey(vol.Name, mk.ToArray(), 4096);
        var mobile = new E2eeFileTransferService(api, state);
        var saved = await mobile.UploadAsync(vol.Name, "test.bin", new MemoryStream(plain), plain.Length);
        using var fs = new E2eeFileSystem(api, vol.Name, 4096, new E2eeKeyRing(mk.ToArray()));
        using var other = new E2eeFileSystem(api, vol.Name, 4096, new E2eeKeyRing(mk.ToArray()));
        Assert.Equal(plain.Length, (await fs.GetEntryAsync("test.bin"))!.Length);
        await using (var append = await other.OpenFileAsync("test.bin", E2eeFileAccess.ReadWrite))
            await append.WriteAsync(new byte[] { 98, 99, 100 }, plain.Length);

        await using (var edit = await fs.OpenFileAsync("test.bin", E2eeFileAccess.ReadWrite))
        {
            Assert.Equal(plain.Length + 3, edit.Length);
            await edit.WriteAsync(new byte[] { 97 }, 0);
        }
        await fs.MoveAsync("test.bin", "TEST.bin", true);
        await fs.MoveAsync("TEST.bin", "TEST.bin", true);
        Assert.Equal(saved.FileId, (await fs.GetEntryAsync("TEST.bin"))!.Id);
        var target = await mobile.UploadAsync(vol.Name, "target.bin", new MemoryStream(plain), plain.Length);
        foreach (string busy in new[] { "TEST.bin", "target.bin" })
        {
            await using var writer = await other.OpenFileAsync(busy, E2eeFileAccess.ReadWrite);
            await Assert.ThrowsAsync<E2eeWriteLeaseException>(() => fs.MoveAsync("TEST.bin", "target.bin", true));
            var both = await api.ListFilesAsync(vol.Name);
            Assert.Contains(both, f => f.FileId == saved.FileId);
            Assert.Contains(both, f => f.FileId == target.FileId);
        }
        await fs.MoveAsync("TEST.bin", "target.bin", true);
        await srv.LockVolumeAsync(name, user);
        await srv.MountAsync(name, user);
        var remaining = Assert.Single(await api.ListFilesAsync(vol.Name));
        Assert.Equal(saved.FileId, remaining.FileId);
        Assert.Equal("target.bin", E2eeFileTransferService.TryDecryptName(remaining.EncryptedName, mk));
        using var output = new MemoryStream();
        await mobile.DownloadAsync(vol.Name, remaining, output);
        plain[0] = 97;
        Assert.Equal(plain.Concat(new byte[] { 98, 99, 100 }).ToArray(), output.ToArray());
    }

    [Theory]
    [InlineData(5000)]
    [InlineData(0)]
    [InlineData(-1)]
    public async Task ResizeAndInterruptedWritesPreserveCommittedBytes(int size)
    {
        (var provider, _) = TestHelper.BuildTestServices();
        await using var lifetime = (IAsyncDisposable)provider;
        using var scope = provider.CreateScope();
        var sp = scope.ServiceProvider;
        var group = sp.GetRequiredService<GroupService>();
        var srv = sp.GetRequiredService<V5TransportService>();
        await sp.GetRequiredService<AccountService>().CreateUserAsync(user, Guid.NewGuid().ToString("N"), "user");
        await group.CreateGroupAsync(name, user);
        var vol = await srv.CreateGroupVolumeAsync(name, user, new CreateGroupE2eeVolumeRequest(name, new VolumeHeader.UserWrappedKey(), 4096));
        byte[] mk = RandomNumberGenerator.GetBytes(32);
        byte[] plain = Enumerable.Repeat((byte)65, 12288).ToArray();
        using var adapter = new ServiceAdapter(srv);
        using var http = new HttpClient(adapter) { BaseAddress = new Uri("https://local.invalid/") };
        var api = new CistaNasApiClient(http);
        using var state = new E2eeSession();
        state.StoreKey(vol.Name, mk.ToArray(), 4096);
        var mobile = new E2eeFileTransferService(api, state);
        var saved = await mobile.UploadAsync(vol.Name, "test.bin", new MemoryStream(plain), plain.Length);
        var web = new CistaNAS.Wasm.Services.E2eeApiClient(http);
        var browserChunk = await web.DownloadChunkAsync(vol.Name, saved.FileId, 0);
        var salt = browserChunk.Data[..E2eeCrypto.SaltSize];
        var key = E2eeCrypto.DeriveFileKey(mk, salt);
        bool before = E2eeCrypto.DecryptChunk(browserChunk.Data, key, 0, salt, browserChunk.Revision).SequenceEqual(plain[..4096]);
        Assert.True(before);
        if (size >= 0)
        {
            using (var fs = new E2eeFileSystem(api, vol.Name, 4096, new E2eeKeyRing(mk.ToArray())))
            {
                await using var h = await fs.OpenFileAsync("test.bin", E2eeFileAccess.ReadWrite);
                await h.SetLengthAsync(size);
                if (size == 0) await h.SetLengthAsync(9000);
                await h.FlushAsync();
            }
            await srv.LockVolumeAsync(name, user);
            await srv.MountAsync(name, user);
            Assert.Equal(size == 0 ? new byte[9000] : plain[..size], await ReadBack());
            return;
        }
        using (var fs = new E2eeFileSystem(api, vol.Name, 4096, new E2eeKeyRing(mk.ToArray())))
        {
            var h1 = await fs.OpenFileAsync("test.bin", E2eeFileAccess.ReadWrite);
            await h1.WriteAsync(new byte[] { 66 }, 4096);
            await h1.WriteAsync(new byte[] { 67 }, 8192);
            adapter.Interrupt = true;
            await Assert.ThrowsAsync<HttpRequestException>(() => h1.DisposeAsync().AsTask());
        }
        adapter.Interrupt = false;
        var visible = await web.DownloadChunkAsync(vol.Name, saved.FileId, 1);
        var hash = await srv.GetChunkHashAsync(name, user, saved.FileId, 1);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(visible.Data)), hash.Hash);
        async Task<byte[]> ReadBack()
        {
            var entry = (await api.ListFilesAsync(vol.Name)).Single();
            using var output = new MemoryStream();
            await mobile.DownloadAsync(vol.Name, entry, output);
            return output.ToArray();
        }
        var before2 = await ReadBack();
        Assert.Equal(plain, before2);
        using (var fs = new E2eeFileSystem(api, vol.Name, 4096, new E2eeKeyRing(mk.ToArray())))
        {
            await using var h2 = await fs.OpenFileAsync("test.bin", E2eeFileAccess.ReadWrite);
            await h2.WriteAsync(new byte[] { 68 }, 0);
            await h2.FlushAsync();
        }
        var after2 = await ReadBack();
        plain[0] = 68;
        Assert.Equal(plain, after2);
    }
}
