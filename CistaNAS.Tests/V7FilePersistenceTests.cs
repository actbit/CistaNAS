using CistaNAS.Shared.Crypto.V7;
using System;
using System.IO;
using System.Security.Cryptography;
using System.Globalization;
using System.Linq;
using System.Threading.Tasks;
using CistaNAS.Shared.Crypto;
using CistaNAS.Web.Models;
using CistaNAS.Web.Crypto.V7;
using CistaNAS.Web.Volume;
using CistaNAS.Web.Services;
using CistaNAS.Web.Storage;
using Microsoft.Extensions.DependencyInjection;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Threading;
using CistaNAS.FileSystem;
using CistaNasApiClient = CistaNAS.Client.Api.CistaNasApiClient;
using E2eeApi = CistaNAS.Client.Api.CistaNasApiClientE2eeExtensions;
using CistaNAS.Mobile.Core.Services;
using CistaNAS.Client;

namespace CistaNAS.Tests;

public sealed class V7FilePersistenceTests
{
    const string user = "alice", name = "review";
    internal sealed class ServiceAdapter(V7TransportService srv) : HttpMessageHandler
    {
        public bool Interrupt;
        public bool LoseFinalizeResponse;
        public int Creates;
        public int Transfers, HashChecks, GroupKeyInfoRequests;
        public Func<Task>? BeforeNextTransfer;
        private static long? ContentGeneration(HttpRequestMessage request)
            => request.Headers.TryGetValues(V7TransferProtocol.ContentGenerationHeader, out var values)
                && long.TryParse(values.Single(), NumberStyles.None, CultureInfo.InvariantCulture, out long generation)
                ? generation : null;
        static HttpResponseMessage Json(object value) => new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(value) };
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage req, CancellationToken ct)
        {
            try { return await DispatchAsync(req, ct); }
            catch (V7EpochChangedException)
            {
                return new HttpResponseMessage(HttpStatusCode.Conflict)
                    { Content = JsonContent.Create(new { code = V7TransferProtocol.EpochChanged }) };
            }
            catch (E2eeReadIntegrityException ex)
            {
                return new HttpResponseMessage(HttpStatusCode.Conflict)
                {
                    Content = JsonContent.Create(new { code = V7TransferProtocol.ReadIntegrityChanged, error = ex.Message }),
                };
            }
        }

        private async Task<HttpResponseMessage> DispatchAsync(HttpRequestMessage req, CancellationToken ct)
        {
            var p = req.RequestUri!.AbsolutePath;
            Assert.StartsWith("/api/v7/groups/review/", p);
            string? token = req.Headers.TryGetValues("X-CistaNAS-Write-Lease", out var leases) ? leases.Single() : null;
            if (p.EndsWith("/entries")) return Json(await srv.ListEntriesAsync(name, user));
            if (p.EndsWith("/transport-key")) return Json(await srv.GetTransportKeyAsync(name, user, (await req.Content!.ReadFromJsonAsync<V7TransportKeyRequest>(ct))!, ct));
            if (p.EndsWith("/group-key-info"))
            {
                Interlocked.Increment(ref GroupKeyInfoRequests);
                return Json(await srv.GetGroupKeyInfoAsync(name, user));
            }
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
                if (p.EndsWith("/pending"))
                {
                    await srv.AbortUploadAsync(name, user, id, token, ct);
                    return Json(new { });
                }
                var query = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(req.RequestUri.Query);
                await srv.DeleteFileAsync(name, user, id, token, ct,
                    long.TryParse(query["expectedRevision"], out long rev) ? rev : null);
                return Json(new { });
            }
            if (p.EndsWith("/finalize"))
            {
                long generation = await srv.FinalizeFileAsync(name, user, id, (await req.Content!.ReadFromJsonAsync<E2eeFinalizeFileRequest>())!, token);
                if (LoseFinalizeResponse) throw new TaskCanceledException("Response timed out");
                var response = Json(new { });
                response.Headers.Add(E2eeTransferProtocol.ContentGenerationHeader, generation.ToString(CultureInfo.InvariantCulture));
                return response;
            }
            int i = int.Parse(p.Split('/').Last());
            if (p.Contains("chunk-hash"))
            {
                HashChecks++;
                var t = await srv.GetChunkHashAsync(name, user, id, i, ct, token, ContentGeneration(req));
                return Json(new { hash = t.Hash, revision = t.Revision });
            }
            int epoch = int.Parse(req.Headers.GetValues(V7TransferProtocol.EpochHeader).Single());
            Transfers++;
            var hook = BeforeNextTransfer;
            BeforeNextTransfer = null;
            if (hook is not null) await hook();
            if (p.Contains("chunks/") && req.Method == HttpMethod.Get)
            {
                var t = await srv.DownloadChunkAsync(name, user, id, i, ct, epoch, ContentGeneration(req));
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(t.Envelope) };
            }
            if (p.Contains("chunks/") && req.Method == HttpMethod.Put)
            {
                if (Interrupt && i == 2)
                {
                    return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
                }
                var body = await req.Content!.ReadAsByteArrayAsync();
                await srv.UploadChunkAsync(name, user, id, i, new MemoryStream(body), body.Length, req.RequestUri.Query == "?replace=true", token, ct, epoch);
                return Json(new { });
            }
            throw new InvalidOperationException(p);
        }
    }


    [Fact]
    public async Task UploadSkipsOnlyPreflightGroupLockAndSurvivesRolloverBetweenChunks()
    {
        var clock = new EpochClock();
        CountGroupLocksStorage? observed = null;
        (var provider, _) = TestHelper.BuildTestServices(clock: clock,
            storageFactory: root => observed = new(new LocalStorageProvider(root)));
        await using var lifetime = (IAsyncDisposable)provider;
        using var scope = provider.CreateScope();
        var sp = scope.ServiceProvider;
        var srv = sp.GetRequiredService<V7TransportService>();
        var keys = sp.GetRequiredService<V7GroupTransportKeyStore>();
        await sp.GetRequiredService<AccountService>().CreateUserAsync(user, Guid.NewGuid().ToString("N"), "user");
        await sp.GetRequiredService<GroupService>().CreateGroupAsync(name, user);
        var vol = await srv.CreateGroupVolumeAsync(name, user, new CreateGroupE2eeVolumeRequest(name, new VolumeHeader.UserWrappedKey(), 4096));
        using var adapter = new ServiceAdapter(srv);
        using var http = new HttpClient(adapter) { BaseAddress = new Uri("https://local.invalid/") };
        var api = new CistaNasApiClient(http);
        byte[] a = RandomNumberGenerator.GetBytes(4096), b = RandomNumberGenerator.GetBytes(58);
        var (fileId, lease) = await api.CreateFileAsync(vol.Name, "encrypted", a.Length + b.Length, 2);
        using (var seed = await keys.EnsureAsync(name)) Assert.Equal(1, seed.Epoch);
        int groupLocks = observed!.Count;
        string volumeId = (await sp.GetRequiredService<VolumeService>().GetVolumeIdAsync(vol.Name))!;
        using (var current = await keys.LoadAsync(name))
        {
            var ctx = new V7TransportChunkContext(name, volumeId, fileId, 0, 0, 0, current!.Epoch, a.Length);
            byte[] wire = V7TransportChunkCrypto.Encrypt(ctx, current.Key, a);
            using var input = new MemoryStream(wire);
            await srv.UploadChunkAsync(name, user, fileId, 0, input, wire.Length, false, lease, clientEpoch: current.Epoch);
        }
        Assert.Equal(2, observed.Count - groupLocks);
        clock.Now += V7Constants.MaxKeyAge;
        await api.UploadChunkAsync(vol.Name, fileId, 1, b, lease);
        using (var rotated = await keys.LoadAsync(name)) Assert.Equal(2, rotated!.Epoch);
        var staged = await srv.ListEntriesAsync(name, user);
        await api.FinalizeFileAsync(vol.Name, fileId, a.Length + b.Length, lease, 2, staged.Revision);
        Assert.Equal(a, (await api.DownloadChunkAsync(vol.Name, fileId, 0)).Data);
        Assert.Equal(b, (await api.DownloadChunkAsync(vol.Name, fileId, 1)).Data);
        await api.ReleaseWriteLeaseAsync(vol.Name, fileId, lease);
    }

    private sealed class CountGroupLocksStorage(IStorageProvider inner) : IStorageProvider
    {
        private int _count;
        public int Count => Volatile.Read(ref _count);
        public string RecoveryIdentity => inner.RecoveryIdentity;
        public Task<byte[]?> ReadAsync(string path, CancellationToken ct = default) => inner.ReadAsync(path, ct);
        public Task WriteAsync(string path, Stream data, CancellationToken ct = default) => inner.WriteAsync(path, data, ct);
        public Task WriteAtomicAsync(string path, Stream data, CancellationToken ct = default) => inner.WriteAtomicAsync(path, data, ct);
        public Task DeleteAsync(string path, CancellationToken ct = default) => inner.DeleteAsync(path, ct);
        public Task<bool> ExistsAsync(string path, CancellationToken ct = default) => inner.ExistsAsync(path, ct);
        public Task<System.Collections.Generic.IReadOnlyList<string>> ListAsync(string? prefix = null, CancellationToken ct = default)
            => inner.ListAsync(prefix, ct);
        public Task<IDisposable> AcquireLockAsync(string path, CancellationToken ct = default)
        {
            if (path.StartsWith("v7/mutations/group/", StringComparison.Ordinal)) Interlocked.Increment(ref _count);
            return inner.AcquireLockAsync(path, ct);
        }
        public void RemoveLock(string path) => inner.RemoveLock(path);
    }

    private sealed class EpochClock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RefreshOnceAfterEpochChangePreservesChunkAndConfirmedSnapshot(bool browser)
    {
        var clock = new EpochClock();
        (var provider, _) = TestHelper.BuildTestServices(clock: clock);
        await using var lifetime = (IAsyncDisposable)provider;
        using var scope = provider.CreateScope();
        var sp = scope.ServiceProvider;
        var group = sp.GetRequiredService<GroupService>();
        var srv = sp.GetRequiredService<V7TransportService>();
        await sp.GetRequiredService<AccountService>().CreateUserAsync(user, Guid.NewGuid().ToString("N"), "user");
        await group.CreateGroupAsync(name, user);
        var vol = await srv.CreateGroupVolumeAsync(name, user, new CreateGroupE2eeVolumeRequest(name, new VolumeHeader.UserWrappedKey(), 4096));
        byte[] plain = Enumerable.Repeat((byte)65, 44).ToArray();
        using var adapter = new ServiceAdapter(srv);
        using var http = new HttpClient(adapter) { BaseAddress = new Uri("https://local.invalid/") };
        var api = new CistaNasApiClient(http);
        var keys = sp.GetRequiredService<V7GroupTransportKeyStore>();
        var wasm = new CistaNAS.Wasm.Services.E2eeApiClient(http);
        var (fileId, lease) = await api.CreateFileAsync(vol.Name, "encrypted", 44, 1);
        var initial = await srv.ListEntriesAsync(name, user);
        adapter.BeforeNextTransfer = () =>
        {
            clock.Now += V7Constants.MaxKeyAge;
            return Task.CompletedTask;
        };
        async Task Upload()
        {
            if (browser) await wasm.UploadChunkAsync(vol.Name, fileId, 0, plain, lease);
            else await api.UploadChunkAsync(vol.Name, fileId, 0, plain, lease);
        }
        await Upload();
        Assert.Equal(2, adapter.Transfers);
        Assert.Equal(1, adapter.HashChecks);
        await Assert.ThrowsAsync<ArgumentException>(() => api.FinalizeFileAsync(vol.Name, fileId, 44, lease, 1));
        await Assert.ThrowsAsync<E2eeCatalogConflictException>(() =>
            api.FinalizeFileAsync(vol.Name, fileId, 44, lease, 1, initial.Revision));
        // A second attempt with an already persisted hash must not write twice.
        adapter.BeforeNextTransfer = () => keys.RotateIfInitializedAsync(name);
        await Upload();
        Assert.Equal(3, adapter.Transfers);
        Assert.Equal(2, adapter.HashChecks);
        var staged = await srv.ListEntriesAsync(name, user);
        long? generation = await api.FinalizeFileAsync(vol.Name, fileId, 44, lease, 1, staged.Revision);
        var confirmed = await srv.ListEntriesAsync(name, user);
        Assert.Equal(Assert.Single(confirmed.Files).ContentGeneration, generation);
        await Assert.ThrowsAsync<E2eeCatalogConflictException>(() => api.AbortUploadAsync(vol.Name, fileId, lease));
        adapter.BeforeNextTransfer = () => keys.RotateIfInitializedAsync(name);
        var chunk = browser ? await wasm.DownloadChunkAsync(vol.Name, fileId, 0) : await api.DownloadChunkAsync(vol.Name, fileId, 0);
        Assert.Equal(5, adapter.Transfers);
        Assert.Equal(plain, chunk.Data);

        await srv.MoveEntryAsync(name, user, new("file", fileId, "renamed", ExpectedRevision: confirmed.Revision));
        await Assert.ThrowsAsync<E2eeCatalogConflictException>(() => api.DeleteFileAsync(vol.Name, fileId, lease, confirmed.Revision));
        await Assert.ThrowsAsync<E2eeCatalogConflictException>(() => wasm.DeleteFileAsync(vol.Name, fileId, lease, expectedRevision: confirmed.Revision));
        Assert.Equal("renamed", Assert.Single(await api.ListFilesAsync(vol.Name)).EncryptedName);
        await Assert.ThrowsAsync<E2eeCatalogConflictException>(() => srv.RewrapFileKeysAsync(name, user,
            new E2eeRewrapFileKeysRequest([], confirmed.Revision)));
        await api.ReleaseWriteLeaseAsync(vol.Name, fileId, lease);
    }

    [Fact]
    public async Task MobilePickerUploadsToV7FolderWithoutReplacingSameName()
    {
        (var provider, _) = TestHelper.BuildTestServices();
        await using var lifetime = (IAsyncDisposable)provider;
        using var scope = provider.CreateScope();
        var sp = scope.ServiceProvider;
        var groups = sp.GetRequiredService<GroupService>();
        var server = sp.GetRequiredService<V7TransportService>();
        await sp.GetRequiredService<AccountService>().CreateUserAsync(user, Guid.NewGuid().ToString("N"), "user");
        await groups.CreateGroupAsync(name, user);
        var volume = await server.CreateGroupVolumeAsync(name, user,
            new CreateGroupE2eeVolumeRequest(name, new VolumeHeader.UserWrappedKey(), 4096));
        byte[] key = RandomNumberGenerator.GetBytes(32);
        using var adapter = new ServiceAdapter(server);
        using var http = new HttpClient(adapter) { BaseAddress = new Uri("https://local.invalid/") };
        var api = new CistaNasApiClient(http);
        var directoryId = Guid.NewGuid().ToString("N");
        var catalog = await E2eeApi.ListEntriesAsync(api, volume.Name);
        await server.CreateDirectoryAsync(name, user, new E2eeCreateDirectoryRequest(
            E2eeCrypto.EncryptFilename("target-folder", key), directoryId, ExpectedRevision: catalog.Revision));
        using var state = new E2eeSession();
        state.StoreKey(volume.Name, key, 4096);
        var transfer = new E2eeFileTransferService(api, state);
        byte[] original = RandomNumberGenerator.GetBytes(4097);
        using var source = new MemoryStream(original);
        await transfer.UploadAsync(volume.Name, "Picked.bin", source, original.Length,
            requireUniqueName: true, parentDirectoryId: directoryId);

        using var duplicate = new MemoryStream([99]);
        await Assert.ThrowsAsync<IOException>(() => transfer.UploadAsync(volume.Name, "picked.bin", duplicate, 1,
            requireUniqueName: true, parentDirectoryId: directoryId));
        var saved = Assert.Single((await E2eeApi.ListEntriesAsync(api, volume.Name)).Files);
        Assert.Equal(directoryId, saved.ParentDirectoryId);
        using var output = await transfer.OpenDecryptedAsync(volume.Name, saved);
        Assert.Equal(SHA256.HashData(original), SHA256.HashData(output.ToArray()));
    }

    [Fact]
    public async Task ReadHandleRejectsACommittedReplacementButIgnoresUnrelatedFiles()
    {
        (var provider, _) = TestHelper.BuildTestServices();
        await using var lifetime = (IAsyncDisposable)provider;
        using var scope = provider.CreateScope();
        var sp = scope.ServiceProvider;
        var group = sp.GetRequiredService<GroupService>();
        var srv = sp.GetRequiredService<V7TransportService>();
        await sp.GetRequiredService<AccountService>().CreateUserAsync(user, Guid.NewGuid().ToString("N"), "user");
        await group.CreateGroupAsync(name, user);
        var vol = await srv.CreateGroupVolumeAsync(name, user,
            new CreateGroupE2eeVolumeRequest(name, new VolumeHeader.UserWrappedKey(), 4096));
        byte[] masterKey = RandomNumberGenerator.GetBytes(32);
        byte[] original = Enumerable.Repeat((byte)65, 8192).ToArray();
        byte[] replacement = Enumerable.Repeat((byte)66, 8192).ToArray();
        using var adapter = new ServiceAdapter(srv);
        using var http = new HttpClient(adapter) { BaseAddress = new Uri("https://local.invalid/") };
        var api = new CistaNasApiClient(http);
        using var state = new E2eeSession();
        state.StoreKey(vol.Name, masterKey.ToArray(), 4096);
        var mobile = new E2eeFileTransferService(api, state);
        await mobile.UploadAsync(vol.Name, "integrity.bin", new MemoryStream(original), original.Length);

        using var reader = new E2eeFileSystem(api, vol.Name, 4096, new E2eeKeyRing(masterKey.ToArray()) { UseChaCha20 = vol.UsesChaCha20Chunks });
        await using var readHandle = await reader.OpenFileAsync("integrity.bin", E2eeFileAccess.Read);
        var before = Assert.Single(await api.ListFilesAsync(vol.Name));

        using (var writer = new E2eeFileSystem(api, vol.Name, 4096, new E2eeKeyRing(masterKey.ToArray()) { UseChaCha20 = vol.UsesChaCha20Chunks }))
        {
            await using var writeHandle = await writer.OpenFileAsync("integrity.bin", E2eeFileAccess.ReadWrite);
            await writeHandle.WriteAsync(replacement, 0);
        }

        await Assert.ThrowsAsync<V7ReadIntegrityChangedException>(() => readHandle.ReadAsync(new byte[1], 0).AsTask());
        var after = Assert.Single(await api.ListFilesAsync(vol.Name));
        Assert.True(after.ContentGeneration > before.ContentGeneration);
        var current = await api.DownloadChunkAsync(vol.Name, after.FileId, 0,
            contentGeneration: after.ContentGeneration);
        Assert.NotEmpty(current.Data);

        // A catalog revision caused by an unrelated file must not invalidate this file's snapshot.
        await mobile.UploadAsync(vol.Name, "unrelated.bin", new MemoryStream(new byte[] { 7 }), 1);
        var unaffected = await api.DownloadChunkAsync(vol.Name, after.FileId, 0,
            contentGeneration: after.ContentGeneration);
        Assert.Equal(current.Data, unaffected.Data);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task MountedVolumeIdentityAvoidsPerChunkLookupWithoutSkippingReadback(bool useUnlockIdentity)
    {
        (var provider, _) = TestHelper.BuildTestServices();
        await using var lifetime = (IAsyncDisposable)provider;
        using var scope = provider.CreateScope();
        var sp = scope.ServiceProvider;
        var group = sp.GetRequiredService<GroupService>();
        var srv = sp.GetRequiredService<V7TransportService>();
        await sp.GetRequiredService<AccountService>().CreateUserAsync(user, Guid.NewGuid().ToString("N"), "user");
        await group.CreateGroupAsync(name, user);
        var vol = await srv.CreateGroupVolumeAsync(name, user,
            new CreateGroupE2eeVolumeRequest(name, new VolumeHeader.UserWrappedKey(), 4096));
        byte[] masterKey = RandomNumberGenerator.GetBytes(32);
        byte[] original = RandomNumberGenerator.GetBytes(4097);
        using var adapter = new ServiceAdapter(srv);
        using var http = new HttpClient(adapter) { BaseAddress = new Uri("https://local.invalid/") };
        var api = new CistaNasApiClient(http);
        var info = await CistaNAS.Client.Api.CistaNasApiClientE2eeV2Extensions.GetGroupKeyInfoAsync(api, vol.Name);
        Assert.False(string.IsNullOrWhiteSpace(info?.VolumeId));
        var options = new E2eeFileSystemOptions { UnlockedV7VolumeId = useUnlockIdentity ? info!.VolumeId : null };
        try
        {
            int metadataBefore = adapter.GroupKeyInfoRequests;
            using (var fs = new E2eeFileSystem(api, vol.Name, 4096,
                new E2eeKeyRing(masterKey) { UseChaCha20 = vol.UsesChaCha20Chunks }, options))
            {
                await using var writer = await fs.OpenFileAsync("roundtrip.bin",
                    E2eeFileAccess.ReadWrite, E2eeOpenDisposition.CreateNew);
                await writer.WriteAsync(original, 0);
                await writer.FlushAsync();
            }
            Assert.Equal(useUnlockIdentity ? 0 : 2, adapter.GroupKeyInfoRequests - metadataBefore);

            metadataBefore = adapter.GroupKeyInfoRequests;
            using var reader = new E2eeFileSystem(api, vol.Name, 4096,
                new E2eeKeyRing(masterKey) { UseChaCha20 = vol.UsesChaCha20Chunks }, options);
            await using var read = await reader.OpenFileAsync("roundtrip.bin");
            byte[] output = new byte[original.Length];
            Assert.Equal(original.Length, await read.ReadAsync(output, 0));
            Assert.Equal(SHA256.HashData(original), SHA256.HashData(output));
            Assert.Equal(useUnlockIdentity ? 0 : 2, adapter.GroupKeyInfoRequests - metadataBefore);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(masterKey);
        }
    }

    [Fact]
    public async Task SameReadWriteHandleUsesCommittedGenerationAfterFlush()
    {
        (var provider, _) = TestHelper.BuildTestServices();
        await using var lifetime = (IAsyncDisposable)provider;
        using var scope = provider.CreateScope();
        var sp = scope.ServiceProvider;
        var group = sp.GetRequiredService<GroupService>();
        var srv = sp.GetRequiredService<V7TransportService>();
        await sp.GetRequiredService<AccountService>().CreateUserAsync(user, Guid.NewGuid().ToString("N"), "user");
        await group.CreateGroupAsync(name, user);
        var vol = await srv.CreateGroupVolumeAsync(name, user,
            new CreateGroupE2eeVolumeRequest(name, new VolumeHeader.UserWrappedKey(), 4096));
        byte[] masterKey = RandomNumberGenerator.GetBytes(32);
        using var adapter = new ServiceAdapter(srv);
        using var http = new HttpClient(adapter) { BaseAddress = new Uri("https://local.invalid/") };
        var api = new CistaNasApiClient(http);
        using var state = new E2eeSession();
        state.StoreKey(vol.Name, masterKey.ToArray(), 4096);
        var mobile = new E2eeFileTransferService(api, state);
        await mobile.UploadAsync(vol.Name, "same-handle.bin", new MemoryStream(new byte[4096]), 4096);

        using var fs = new E2eeFileSystem(api, vol.Name, 4096, new E2eeKeyRing(masterKey.ToArray()) { UseChaCha20 = vol.UsesChaCha20Chunks });
        await using var handle = await fs.OpenFileAsync("same-handle.bin", E2eeFileAccess.ReadWrite);
        await handle.WriteAsync(new byte[] { 7 }, 0);
        E2eeFileHandle? concurrent = null;
        adapter.BeforeNextTransfer = async () =>
            concurrent = await fs.OpenFileAsync("same-handle.bin", E2eeFileAccess.Read);
        long oldGeneration = handle.ContentGeneration;
        await handle.FlushAsync();
        await using var pinned = Assert.IsType<E2eeFileHandle>(concurrent);
        Assert.Equal(oldGeneration, pinned.ContentGeneration);
        await Assert.ThrowsAsync<V7ReadIntegrityChangedException>(() => pinned.ReadAsync(new byte[1], 0).AsTask());
        byte[] result = new byte[1];
        await handle.ReadAsync(result, 0);
        Assert.Equal(7, result[0]);
    }

    [Fact]
    public async Task LegacyDokanV7WriterFinalizesWithCatalogRevision()
    {
        (var provider, _) = TestHelper.BuildTestServices();
        await using var lifetime = (IAsyncDisposable)provider;
        using var scope = provider.CreateScope();
        var sp = scope.ServiceProvider;
        var group = sp.GetRequiredService<GroupService>();
        var srv = sp.GetRequiredService<V7TransportService>();
        await sp.GetRequiredService<AccountService>().CreateUserAsync(user, Guid.NewGuid().ToString("N"), "user");
        await group.CreateGroupAsync(name, user);
        var vol = await srv.CreateGroupVolumeAsync(name, user,
            new CreateGroupE2eeVolumeRequest(name, new VolumeHeader.UserWrappedKey(), 4096));
        byte[] masterKey = RandomNumberGenerator.GetBytes(32);
        using var adapter = new ServiceAdapter(srv);
        using var http = new HttpClient(adapter) { BaseAddress = new Uri("https://local.invalid/") };
        var api = new CistaNasApiClient(http);
        using var state = new E2eeSession();
        state.StoreKey(vol.Name, masterKey.ToArray(), 4096);
        var mobile = new E2eeFileTransferService(api, state);
        await mobile.UploadAsync(vol.Name, "dokan.bin", new MemoryStream(new byte[4096]), 4096);
        var before = Assert.Single(await api.ListFilesAsync(vol.Name));

        using var fs = new CistaNasFileSystem(api, masterKey.ToArray(), vol.Name, chunkSize: 4096);
        var writeState = new CistaNasFileSystem.E2eeChunkWriteState(fs, "dokan.bin", before.FileId);
        try
        {
            writeState.Write(new byte[] { 9 }, 0, 1, 0);
            fs.UploadWriteState(writeState);
            Assert.Equal(Assert.Single(await api.ListFilesAsync(vol.Name)).ContentGeneration, writeState.ExistingContentGeneration);
        }
        finally { writeState.Dispose(); }

        var after = Assert.Single(await api.ListFilesAsync(vol.Name));
        Assert.True(after.ContentGeneration > before.ContentGeneration);

        var newState = new CistaNasFileSystem.E2eeChunkWriteState(fs, "dokan-new.bin", null);
        try
        {
            newState.Write(new byte[] { 4, 5, 6 }, 0, 3, 0);
            fs.UploadWriteState(newState);
            var created = (await api.ListFilesAsync(vol.Name)).Single(f => f.FileId == newState.ExistingFileId);
            Assert.Equal(created.ContentGeneration, newState.ExistingContentGeneration);
        }
        finally { newState.Dispose(); }
        Assert.Equal(2, (await api.ListFilesAsync(vol.Name)).Count);
    }

    [Fact]
    public async Task DirectoryRevisionZeroAndLegacyDuplicatesAreHandled()
    {
        (var provider, _) = TestHelper.BuildTestServices();
        await using var lifetime = (IAsyncDisposable)provider;
        using var scope = provider.CreateScope();
        var sp = scope.ServiceProvider;
        var group = sp.GetRequiredService<GroupService>();
        var srv = sp.GetRequiredService<V7TransportService>();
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
        using var fs = new E2eeFileSystem(api, vol.Name, 4096, new E2eeKeyRing(mk.ToArray()) { UseChaCha20 = vol.UsesChaCha20Chunks });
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
        var srv = sp.GetRequiredService<V7TransportService>();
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
        using var fs = new E2eeFileSystem(api, vol.Name, 4096, new E2eeKeyRing(mk.ToArray()) { UseChaCha20 = vol.UsesChaCha20Chunks });
        using var other = new E2eeFileSystem(api, vol.Name, 4096, new E2eeKeyRing(mk.ToArray()) { UseChaCha20 = vol.UsesChaCha20Chunks });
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
        var srv = sp.GetRequiredService<V7TransportService>();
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
        using var fs = new E2eeFileSystem(api, vol.Name, 4096, new E2eeKeyRing(mk.ToArray()) { UseChaCha20 = vol.UsesChaCha20Chunks });
        using var other = new E2eeFileSystem(api, vol.Name, 4096, new E2eeKeyRing(mk.ToArray()) { UseChaCha20 = vol.UsesChaCha20Chunks });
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
        using var recovered = new E2eeFileSystem(api, vol.Name, 4096, new E2eeKeyRing(mk.ToArray()) { UseChaCha20 = vol.UsesChaCha20Chunks });
        var entries = await recovered.ListDirectoryAsync("");
        Assert.Equal(2, entries.Count);
        Assert.Contains(entries, e => e.Name == "new.bin");
        Assert.Contains(entries, e => e.Name.StartsWith("conflict-", StringComparison.Ordinal));
        Assert.Contains(entries, e => e.Id == duplicate.FileId);
        Assert.Contains(entries, e => e.Id == survivor.FileId);
    }

    [Fact]
    public async Task DokanCleanupDeletesAFileCreatedByTheSamePendingHandle()
    {
        (var provider, _) = TestHelper.BuildTestServices();
        await using var lifetime = (IAsyncDisposable)provider;
        using var scope = provider.CreateScope();
        var sp = scope.ServiceProvider;
        var group = sp.GetRequiredService<GroupService>();
        var srv = sp.GetRequiredService<V7TransportService>();
        await sp.GetRequiredService<AccountService>().CreateUserAsync(user, Guid.NewGuid().ToString("N"), "user");
        await group.CreateGroupAsync(name, user);
        var vol = await srv.CreateGroupVolumeAsync(name, user,
            new CreateGroupE2eeVolumeRequest(name, new VolumeHeader.UserWrappedKey(), 4096));
        byte[] mk = RandomNumberGenerator.GetBytes(32);
        using var adapter = new ServiceAdapter(srv);
        using var http = new HttpClient(adapter) { BaseAddress = new Uri("https://local.invalid/") };
        var api = new CistaNasApiClient(http);
        using var fs = new E2eeFileSystem(api, vol.Name, 4096, new E2eeKeyRing(mk) { UseChaCha20 = vol.UsesChaCha20Chunks });
        using var dokan = new CistaNAS.Client.CistaNasE2eeDokanFileSystem(fs);
        var info = new E2eeDiffAppendTests.StubFileInfo { DeletePending = true };
        var access = DokanNet.FileAccess.WriteData | DokanNet.FileAccess.GenericWrite;

        Assert.Equal(DokanNet.DokanResult.Success, dokan.CreateFile("pending.bin", access,
            FileShare.ReadWrite | FileShare.Delete, FileMode.CreateNew, FileOptions.None,
            FileAttributes.Normal, info));
        Assert.Equal(DokanNet.DokanResult.Success,
            dokan.WriteFile("pending.bin", [7, 8, 9], out int written, 0, info));
        Assert.Equal(3, written);
        Assert.Equal(DokanNet.DokanResult.Success, dokan.DeleteFile("pending.bin", info));
        dokan.Cleanup("pending.bin", info);

        Assert.Empty(await api.ListFilesAsync(vol.Name));
    }

    [Fact]
    public async Task DokanRenameReusesTheLeaseOfAnOpenWriter()
    {
        (var provider, _) = TestHelper.BuildTestServices();
        await using var lifetime = (IAsyncDisposable)provider;
        using var scope = provider.CreateScope();
        var sp = scope.ServiceProvider;
        var group = sp.GetRequiredService<GroupService>();
        var srv = sp.GetRequiredService<V7TransportService>();
        await sp.GetRequiredService<AccountService>().CreateUserAsync(user, Guid.NewGuid().ToString("N"), "user");
        await group.CreateGroupAsync(name, user);
        var vol = await srv.CreateGroupVolumeAsync(name, user,
            new CreateGroupE2eeVolumeRequest(name, new VolumeHeader.UserWrappedKey(), 4096));
        byte[] mk = RandomNumberGenerator.GetBytes(32);
        byte[] plain = [1, 2, 3];
        using var adapter = new ServiceAdapter(srv);
        using var http = new HttpClient(adapter) { BaseAddress = new Uri("https://local.invalid/") };
        var api = new CistaNasApiClient(http);
        using var state = new E2eeSession();
        state.StoreKey(vol.Name, mk.ToArray(), 4096);
        var mobile = new E2eeFileTransferService(api, state);
        await mobile.UploadAsync(vol.Name, "source.bin", new MemoryStream(plain), plain.Length);
        using var fs = new E2eeFileSystem(api, vol.Name, 4096, new E2eeKeyRing(mk) { UseChaCha20 = vol.UsesChaCha20Chunks });
        using var dokan = new CistaNAS.Client.CistaNasE2eeDokanFileSystem(fs);
        var info = new E2eeDiffAppendTests.StubFileInfo();
        var access = DokanNet.FileAccess.WriteData | DokanNet.FileAccess.GenericWrite;

        Assert.Equal(DokanNet.DokanResult.Success, dokan.CreateFile("source.bin", access,
            FileShare.ReadWrite | FileShare.Delete, FileMode.Open, FileOptions.None,
            FileAttributes.Normal, info));
        Assert.Equal(DokanNet.DokanResult.Success,
            dokan.MoveFile("source.bin", "renamed.bin", false, info));
        dokan.Cleanup("renamed.bin", info);

        Assert.Null(await fs.GetEntryAsync("source.bin"));
        Assert.NotNull(await fs.GetEntryAsync("renamed.bin"));
    }

    [Fact]
    public async Task DokanShareModePreventsConflictingOpenUntilCleanup()
    {
        (var provider, _) = TestHelper.BuildTestServices();
        await using var lifetime = (IAsyncDisposable)provider;
        using var scope = provider.CreateScope();
        var sp = scope.ServiceProvider;
        var group = sp.GetRequiredService<GroupService>();
        var srv = sp.GetRequiredService<V7TransportService>();
        await sp.GetRequiredService<AccountService>().CreateUserAsync(user, Guid.NewGuid().ToString("N"), "user");
        await group.CreateGroupAsync(name, user);
        var vol = await srv.CreateGroupVolumeAsync(name,
            user, new CreateGroupE2eeVolumeRequest(name, new VolumeHeader.UserWrappedKey(), 4096));
        byte[] mk = RandomNumberGenerator.GetBytes(32);
        using var adapter = new ServiceAdapter(srv);
        using var http = new HttpClient(adapter) { BaseAddress = new Uri("https://local.invalid/") };
        var api = new CistaNasApiClient(http);
        using var state = new E2eeSession();
        state.StoreKey(vol.Name, mk.ToArray(), 4096);
        await new E2eeFileTransferService(api, state).UploadAsync(
            vol.Name, "shared.bin", new MemoryStream([1]), 1);
        using var fs = new E2eeFileSystem(api, vol.Name, 4096, new E2eeKeyRing(mk) { UseChaCha20 = vol.UsesChaCha20Chunks });
        using var dokan = new CistaNAS.Client.CistaNasE2eeDokanFileSystem(fs);
        var first = new E2eeDiffAppendTests.StubFileInfo();
        var second = new E2eeDiffAppendTests.StubFileInfo();

        Assert.Equal(DokanNet.DokanResult.Success, dokan.CreateFile("shared.bin",
            DokanNet.FileAccess.ReadData, FileShare.None, FileMode.Open, FileOptions.None,
            FileAttributes.Normal, first));
        Assert.Equal(DokanNet.DokanResult.SharingViolation, dokan.CreateFile("shared.bin",
            DokanNet.FileAccess.ReadData, FileShare.Read, FileMode.Open, FileOptions.None,
            FileAttributes.Normal, second));
        dokan.Cleanup("shared.bin", first);
        Assert.Equal(DokanNet.DokanResult.Success, dokan.CreateFile("shared.bin",
            DokanNet.FileAccess.ReadData, FileShare.Read, FileMode.Open, FileOptions.None,
            FileAttributes.Normal, second));
        dokan.Cleanup("shared.bin", second);

        foreach (var open in new[] { first, second })
            Assert.Equal(DokanNet.DokanResult.Success, dokan.CreateFile("shared.bin",
                DokanNet.FileAccess.ReadData, FileShare.Read | FileShare.Delete, FileMode.Open,
                FileOptions.None, FileAttributes.Normal, open));
        Assert.Equal(DokanNet.DokanResult.Success, dokan.MoveFile("shared.bin", "moved.bin", false, first));
        dokan.Cleanup("shared.bin", first);
        Assert.Equal(DokanNet.DokanResult.SharingViolation, dokan.CreateFile("moved.bin",
            DokanNet.FileAccess.WriteData, FileShare.ReadWrite, FileMode.Open, FileOptions.None,
            FileAttributes.Normal, first));
        second.DeletePending = true;
        Assert.Equal(DokanNet.DokanResult.Success, dokan.DeleteFile("shared.bin", second));
        dokan.Cleanup("shared.bin", second);
        Assert.Empty(await api.ListFilesAsync(vol.Name));
    }

    [Fact]
    public async Task DokanReadOnlyOpenOrCreateCreatesAnEmptyFile()
    {
        (var provider, _) = TestHelper.BuildTestServices();
        await using var lifetime = (IAsyncDisposable)provider;
        using var scope = provider.CreateScope();
        var sp = scope.ServiceProvider;
        var group = sp.GetRequiredService<GroupService>();
        var srv = sp.GetRequiredService<V7TransportService>();
        await sp.GetRequiredService<AccountService>().CreateUserAsync(user, Guid.NewGuid().ToString("N"), "user");
        await group.CreateGroupAsync(name, user);
        var vol = await srv.CreateGroupVolumeAsync(name, user,
            new CreateGroupE2eeVolumeRequest(name, new VolumeHeader.UserWrappedKey(), 4096));
        byte[] mk = RandomNumberGenerator.GetBytes(32);
        using var adapter = new ServiceAdapter(srv);
        using var http = new HttpClient(adapter) { BaseAddress = new Uri("https://local.invalid/") };
        var api = new CistaNasApiClient(http);
        using var fs = new E2eeFileSystem(api, vol.Name, 4096, new E2eeKeyRing(mk) { UseChaCha20 = vol.UsesChaCha20Chunks });
        using var dokan = new CistaNAS.Client.CistaNasE2eeDokanFileSystem(fs);
        var info = new E2eeDiffAppendTests.StubFileInfo();

        Assert.Equal(DokanNet.DokanResult.Success, dokan.CreateFile("empty.bin",
            DokanNet.FileAccess.ReadData, FileShare.Read, FileMode.OpenOrCreate,
            FileOptions.None, FileAttributes.Normal, info));
        Assert.Equal(DokanNet.DokanResult.Success,
            dokan.ReadFile("empty.bin", new byte[1], out int bytesRead, 0, info));
        Assert.Equal(0, bytesRead);
        dokan.Cleanup("empty.bin", info);

        var saved = Assert.Single(await api.ListFilesAsync(vol.Name));
        Assert.Equal(0, saved.EncryptedLength - E2eeCrypto.SaltSize - saved.ChunkCount * E2eeCrypto.ChunkOverhead);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DokanCleanupCommitsPendingDeleteForAnOpenFile(bool dirty)
    {
        (var provider, _) = TestHelper.BuildTestServices();
        await using var lifetime = (IAsyncDisposable)provider;
        using var scope = provider.CreateScope();
        var sp = scope.ServiceProvider;
        var group = sp.GetRequiredService<GroupService>();
        var srv = sp.GetRequiredService<V7TransportService>();
        await sp.GetRequiredService<AccountService>().CreateUserAsync(user, Guid.NewGuid().ToString("N"), "user");
        await group.CreateGroupAsync(name, user);
        var vol = await srv.CreateGroupVolumeAsync(name, user, new CreateGroupE2eeVolumeRequest(name, new VolumeHeader.UserWrappedKey(), 4096));
        byte[] mk = RandomNumberGenerator.GetBytes(32);
        byte[] plain = Enumerable.Repeat((byte)65, 4096).ToArray();
        using var adapter = new ServiceAdapter(srv);
        using var http = new HttpClient(adapter) { BaseAddress = new Uri("https://local.invalid/") };
        var api = new CistaNasApiClient(http);
        using var state = new E2eeSession();
        state.StoreKey(vol.Name, mk.ToArray(), 4096);
        var mobile = new E2eeFileTransferService(api, state);
        await mobile.UploadAsync(vol.Name, "delete.bin", new MemoryStream(plain), plain.Length);
        using var fs = new E2eeFileSystem(api, vol.Name, 4096, new E2eeKeyRing(mk.ToArray()) { UseChaCha20 = vol.UsesChaCha20Chunks });
        using var dokan = new CistaNAS.Client.CistaNasE2eeDokanFileSystem(fs);
        var info = new E2eeDiffAppendTests.StubFileInfo { DeletePending = true };

        var access = dirty ? DokanNet.FileAccess.GenericWrite | DokanNet.FileAccess.Delete : DokanNet.FileAccess.ReadData;
        Assert.Equal(DokanNet.DokanResult.Success, dokan.CreateFile("delete.bin", access,
            FileShare.ReadWrite | FileShare.Delete, FileMode.Open, FileOptions.None, FileAttributes.Normal, info));
        if (dirty)
        {
            Assert.Equal(DokanNet.DokanResult.Success, dokan.WriteFile("delete.bin", [42], out int written, 0, info));
            Assert.Equal(1, written);
        }
        Assert.Equal(DokanNet.DokanResult.Success, dokan.DeleteFile("delete.bin", info));
        dokan.Cleanup("delete.bin", info);

        Assert.Empty(await api.ListFilesAsync(vol.Name));
    }

    [Fact]
    public async Task AppendSurvivesCachedOpenAndReplacementIsAtomic()
    {
        (var provider, _) = TestHelper.BuildTestServices();
        await using var lifetime = (IAsyncDisposable)provider;
        using var scope = provider.CreateScope();
        var sp = scope.ServiceProvider;
        var group = sp.GetRequiredService<GroupService>();
        var srv = sp.GetRequiredService<V7TransportService>();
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
        using var fs = new E2eeFileSystem(api, vol.Name, 4096, new E2eeKeyRing(mk.ToArray()) { UseChaCha20 = vol.UsesChaCha20Chunks });
        using var other = new E2eeFileSystem(api, vol.Name, 4096, new E2eeKeyRing(mk.ToArray()) { UseChaCha20 = vol.UsesChaCha20Chunks });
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
        var srv = sp.GetRequiredService<V7TransportService>();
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
        bool before = E2eeCrypto.DecryptChunk(browserChunk.Data, key, 0, salt, browserChunk.Revision, E2eeCrypto.ChunkAlgorithm(vol.UsesChaCha20Chunks)).SequenceEqual(plain[..4096]);
        Assert.True(before);
        if (size >= 0)
        {
            using (var fs = new E2eeFileSystem(api, vol.Name, 4096, new E2eeKeyRing(mk.ToArray()) { UseChaCha20 = vol.UsesChaCha20Chunks }))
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
        using (var fs = new E2eeFileSystem(api, vol.Name, 4096, new E2eeKeyRing(mk.ToArray()) { UseChaCha20 = vol.UsesChaCha20Chunks }))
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
        using (var fs = new E2eeFileSystem(api, vol.Name, 4096, new E2eeKeyRing(mk.ToArray()) { UseChaCha20 = vol.UsesChaCha20Chunks }))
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
