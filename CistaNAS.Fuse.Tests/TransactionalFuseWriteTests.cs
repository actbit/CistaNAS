using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Client.Api;
using CistaNAS.FileSystem;
using CistaNAS.FileSystem.Fuse;
using CistaNAS.Shared.Crypto;

namespace CistaNAS.Fuse.Tests;

[Collection("Linux kernel mounts")]
public sealed class TransactionalFuseWriteTests
{
    private const int ChunkSize = 4096;
    private const string Volume = "vol";
    private const string PlainName = "plain.txt";
    private sealed class FakeExistingE2eeFileServer(byte[] masterKey, byte[] plain, byte[] fileKey, byte[] fileSalt) : HttpMessageHandler
    {
        public const string FileId = "f1";
        private readonly byte[] _storedChunk = E2eeCrypto.EncryptChunk(plain, fileKey, 0, fileSalt, isFirstChunk: true);

        /// <summary>差分アップロードされた暗号文（チャンクインデックス → 暗号文）。</summary>
        public Dictionary<int, byte[]> UploadedChunks { get; } = new();

        /// <summary>upload-chunk リクエストの総数（再送検出用）。</summary>
        public int UploadCount { get; private set; }
        public int Leases { get; private set; }
        public int FinalizeCount { get; private set; }
        public bool RejectFinalize { get; set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            string path = request.RequestUri!.AbsolutePath;
            var segments = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
            string op = segments.Length >= 5 ? segments[4] : "";

            if (op == "entries" && request.Method == HttpMethod.Get && segments.Length == 5)
            {
                int chunkCount = (plain.Length + ChunkSize - 1) / ChunkSize;
                string encName = E2eeCrypto.EncryptFilename(PlainName, masterKey);
                long encLength = E2eeCrypto.SaltSize + plain.Length + (long)E2eeCrypto.ChunkOverhead * chunkCount;
                var payload = new
                {
                    files = new[]
                    {
                        new
                        {
                            fileId = FileId,
                            encryptedName = encName,
                            encryptedLength = encLength,
                            chunkCount,
                            createdAt = "2026-01-01T00:00:00Z",
                            modifiedAt = "2026-01-01T00:00:00Z",
                        },
                    },
                };
                return JsonR(HttpStatusCode.OK, JsonSerializer.Serialize(payload));
            }

            // .../files/{id}/write-lease/renew
            if (op == "files" && segments.Length >= 7 && segments[6] == "write-lease"
                && segments[^1] == "renew" && request.Method == HttpMethod.Post)
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NoContent));

            // .../files/{id}/write-lease
            if (op == "files" && segments.Length >= 6 && segments[^1] == "write-lease")
            {
                if (request.Method == HttpMethod.Post)
                    { if (++Leases > 1) return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Locked)); return JsonR(HttpStatusCode.OK, """{"token":"lease-1"}"""); }
                if (request.Method == HttpMethod.Delete)
                    return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NoContent));
            }

            if (op == "download-chunk" && request.Method == HttpMethod.Get)
            {
                Assert.Equal(0, int.Parse(segments[6]));
                var res = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(_storedChunk) };
                res.Headers.Add("X-Chunk-Revision", "0");
                return Task.FromResult(res);
            }

            if (op == "chunk-hash" && request.Method == HttpMethod.Get)
                return JsonR(HttpStatusCode.OK, JsonSerializer.Serialize(new
                {
                    hash = Convert.ToHexString(SHA256.HashData(_storedChunk)), revision = 0
                }));

            if (op == "upload-chunk" && request.Method == HttpMethod.Post)
            {
                int index = int.Parse(segments[6]);
                UploadedChunks[index] = request.Content!.ReadAsByteArrayAsync(ct).GetAwaiter().GetResult();
                UploadCount++;
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NoContent));
            }

            if (op == "finalize-file" && request.Method == HttpMethod.Patch)
            {
                FinalizeCount++;
                return Task.FromResult(new HttpResponseMessage(RejectFinalize ? HttpStatusCode.BadRequest : HttpStatusCode.NoContent));
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        }

        private static Task<HttpResponseMessage> JsonR(HttpStatusCode code, string json) => Task.FromResult(new HttpResponseMessage(code)
        {
            Content = new StringContent(json, System.Text.Encoding.UTF8, "application/json"),
        });
    }

    [Theory]
    [InlineData(false, false, 1)]
    [InlineData(true, false, 1)]
    [InlineData(true, true, 2)]
    public async Task DokanCloseDoesNotRetryFailedExplicitFlush(bool failExplicit, bool retryExplicit, int expectedFinalizeCount)
    {
        byte[] master = E2eeCrypto.GenerateMasterKey();
        byte[] salt = E2eeCrypto.GenerateFileSalt();
        byte[] key = E2eeCrypto.DeriveFileKey(master, salt);
        using var server = new FakeExistingE2eeFileServer(master, [1, 2, 3, 4], key, salt);
        using var http = new HttpClient(server) { BaseAddress = new Uri("http://127.0.0.1/") };
        await using var fs = new E2eeFileSystem(new CistaNasApiClient(http), Volume, ChunkSize, new E2eeKeyRing(master));
        var handle = await fs.OpenFileAsync(PlainName, E2eeFileAccess.ReadWrite);
        try
        {
            await handle.WriteAsync(new byte[] { 9 }, 1);
            if (failExplicit)
            {
                server.RejectFinalize = true;
                await Assert.ThrowsAnyAsync<HttpRequestException>(() => handle.FlushForDokanAsync());
                server.RejectFinalize = false;
                if (retryExplicit) await handle.FlushForDokanAsync();
            }
        }
        finally { await handle.DisposeAsync(); }
        Assert.Equal(expectedFinalizeCount, server.FinalizeCount);
    }

    [KernelFuseFact]
    public Task KernelFtruncateUsesTheSameLeaseAndPreservesExplicitFlush()
        => CheckKernelTruncateAsync(pathOnly: false);

    [KernelFuseFact]
    public Task KernelPathTruncateCommitsWithoutAnOpenDescriptor()
        => CheckKernelTruncateAsync(pathOnly: true);

    [KernelFuseFact]
    public Task KernelPathTruncateReturnsEioAndRetainsOriginalOnCommitFailure()
        => CheckKernelTruncateAsync(pathOnly: true, rejectFinalize: true);

    private static async Task CheckKernelTruncateAsync(bool pathOnly, bool rejectFinalize = false)
    {
        byte[] master = E2eeCrypto.GenerateMasterKey();
        byte[] salt = E2eeCrypto.GenerateFileSalt();
        byte[] key = E2eeCrypto.DeriveFileKey(master, salt);
        using var server = new FakeExistingE2eeFileServer(master, [1, 2, 3, 4], key, salt) { RejectFinalize = rejectFinalize };
        using var http = new HttpClient(server) { BaseAddress = new Uri("http://127.0.0.1/") };
        await using var fs = new E2eeFileSystem(new CistaNasApiClient(http), Volume, ChunkSize, new E2eeKeyRing(master));
        var mount = Directory.CreateTempSubdirectory("cista-fd-");
        await using var adapter = new E2eeFuseAdapter(fs, new() { MountPoint = mount.FullName, CommitOnRelease = false });
        var loop = Task.Factory.StartNew(() => LinuxE2eeFuseMountHost.RunWritableForeground(adapter),
            CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        try
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
            while (await Exec("mountpoint", "-q", mount.FullName) != 0)
            {
                if (loop.IsCompleted) { await loop; throw new IOException("Mount failed."); }
                await Task.Delay(40, deadline.Token);
            }
            string path = Path.Combine(mount.FullName, PlainName);
            if (pathOnly)
            {
                int result = NativePathTruncate(path, 0);
                int errno = System.Runtime.InteropServices.Marshal.GetLastPInvokeError();
                Assert.Equal(rejectFinalize ? -1 : 0, result);
                if (rejectFinalize)
                {
                    Assert.Equal(5, errno); // EIO from FUSE, not a successful truncation.
                    Assert.Equal(new byte[] { 1, 2, 3, 4 }, await File.ReadAllBytesAsync(path));
                }
                Assert.Equal(1, server.FinalizeCount);
                Assert.Equal(1, server.Leases);
                return;
            }

            using var file = File.OpenHandle(path, FileMode.Open,
                FileAccess.ReadWrite, FileShare.Read);
            Assert.Equal(0, NativeTruncate(file, 0));
            Assert.Equal(0, server.FinalizeCount);
            Assert.Equal(1, server.Leases);
            RandomAccess.Write(file, new byte[] { 9, 8, 7 }, 0);
            Assert.Equal(0, server.FinalizeCount);
            Assert.Equal(0, NativeSync(file));
            Assert.Equal(1, server.FinalizeCount);
        }
        finally
        {
            if (await Exec("mountpoint", "-q", mount.FullName) == 0)
                Assert.Equal(0, await Exec("fusermount3", "-u", mount.FullName));
            await loop.WaitAsync(TimeSpan.FromSeconds(8));
            mount.Delete();
        }
        Assert.Equal(1, server.FinalizeCount);
    }

    [LinuxOnlyTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ExclusiveCreateRefusesAnExistingFileWithoutTakingItsLease(bool truncate)
    {
        byte[] master = E2eeCrypto.GenerateMasterKey();
        byte[] salt = E2eeCrypto.GenerateFileSalt();
        byte[] key = E2eeCrypto.DeriveFileKey(master, salt);
        using var server = new FakeExistingE2eeFileServer(master, [1, 2, 3, 4], key, salt);
        using var http = new HttpClient(server) { BaseAddress = new Uri("http://127.0.0.1/") };
        await using var fs = new E2eeFileSystem(new CistaNasApiClient(http), Volume, ChunkSize,
            new E2eeKeyRing(master));
        await using var adapter = new E2eeFuseAdapter(fs, new()
        {
            MountPoint = Path.GetTempPath(), CommitOnRelease = false,
        });

        var failure = await Assert.ThrowsAnyAsync<IOException>(
            () => adapter.OpenAsync(PlainName, write: true, create: true, truncate, exclusive: true));

        Assert.Equal("The file already exists.", failure.Message);
        Assert.Equal(0, server.Leases);
        Assert.Equal(0, server.UploadCount);
        Assert.Equal(0, server.FinalizeCount);
    }
    [System.Runtime.InteropServices.DllImport("libc", EntryPoint = "truncate", SetLastError = true)]
    private static extern int NativePathTruncate(
        [System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.LPUTF8Str)] string path, long length);

    [System.Runtime.InteropServices.DllImport("libc", EntryPoint = "ftruncate", SetLastError = true)]
    private static extern int NativeTruncate(Microsoft.Win32.SafeHandles.SafeFileHandle fd, long length);

    [System.Runtime.InteropServices.DllImport("libc", EntryPoint = "fsync", SetLastError = true)]
    private static extern int NativeSync(Microsoft.Win32.SafeHandles.SafeFileHandle fd);

    private static async Task<int> Exec(string name, params string[] args)
    {
        var info = new System.Diagnostics.ProcessStartInfo(name) { UseShellExecute = false };
        foreach (var arg in args) info.ArgumentList.Add(arg);
        using var proc = System.Diagnostics.Process.Start(info)!;
        await proc.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(4));
        return proc.ExitCode;
    }

    [LinuxOnlyTheory]
    [InlineData(false, false, 0)]
    [InlineData(true, false, 1)]
    [InlineData(true, true, 1)]
    public async Task TransactionalFuseReleaseDoesNotPublishWithoutAnExplicitFlush(
        bool flush, bool rejectFinalize, int expectedFinalizes)
    {
        byte[] master = RandomNumberGenerator.GetBytes(32);
        byte[] salt = E2eeCrypto.GenerateFileSalt();
        byte[] key = E2eeCrypto.DeriveFileKey(master, salt);
        using var server = new FakeExistingE2eeFileServer(master, [1, 2, 3, 4], key, salt)
        {
            RejectFinalize = rejectFinalize,
        };
        using var http = new HttpClient(server) { BaseAddress = new Uri("http://127.0.0.1/") };
        await using var fs = new E2eeFileSystem(new CistaNasApiClient(http), Volume, ChunkSize, new E2eeKeyRing(master));
        await using var adapter = new E2eeFuseAdapter(fs, new E2eeFuseMountOptions
        {
            MountPoint = Path.GetTempPath(), CommitOnRelease = false,
        });
        ulong handle = await adapter.OpenAsync(PlainName, write: true, create: false, truncate: false);
        await adapter.WriteAsync(handle, new byte[] { 9 }, 0);
        if (rejectFinalize)
        {
            await Assert.ThrowsAsync<HttpRequestException>(() => adapter.FlushAsync(handle));
            await Assert.ThrowsAsync<IOException>(() => adapter.FlushAsync(handle));
        }
        else if (flush)
            await adapter.FlushAsync(handle);
        await adapter.ReleaseAsync(handle);
        Assert.Equal(expectedFinalizes, server.FinalizeCount);
        if (flush) Assert.NotEmpty(server.UploadedChunks);
    }

}


internal sealed class LinuxOnlyTheoryAttribute : TheoryAttribute
{
    public LinuxOnlyTheoryAttribute()
    {
        if (!OperatingSystem.IsLinux())
            Skip = "Requires the Linux FUSE adapter.";
    }
}