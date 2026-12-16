using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using CistaNAS.Client.Api;
using CistaNAS.Client.Services;
using CistaNAS.FileSystem;
using CistaNAS.FileSystem.Fuse;
using CistaNAS.FileSystem.Smb;
using CistaNAS.Shared.Crypto;

namespace CistaNAS.Fuse.Tests;

public sealed class RealSmb3WriteTests
{
    [DisposableSmb3BackendFact]
    [Trait("Category", "RequiresDisposableSmb3Backend")]
    public Task Smb3WritesAndOverwritesCanBeReadByAnIndependentE2eeClient()
        => RunRoundTripAsync(withSamba: true);

    [DisposableSmb3BackendFact]
    [Trait("Category", "RequiresDisposableSmb3Backend")]
    public Task DirectFuseWritesAndOverwritesCanBeReadByAnIndependentE2eeClient()
        => RunRoundTripAsync(withSamba: false);

    [DisposableSmb3BackendFact]
    [Trait("Category", "RequiresDisposableSmb3Backend")]
    public Task AdapterWritesAndOverwritesCanBeReadByAnIndependentE2eeClient()
        => RunRoundTripAsync(withSamba: false, adapterOnly: true);

    [DisposableSmb3BackendFact]
    [Trait("Category", "RequiresDisposableSmb3Backend")]
    public Task Smb3InterruptedChunkWritePreservesTheOldVersionAndCanRetry()
        => RunRoundTripAsync(withSamba: true, exerciseInterruptedWrite: true);

    private static async Task RunRoundTripAsync(bool withSamba, bool adapterOnly = false,
        bool exerciseInterruptedWrite = false)
    {
        Assert.True(OperatingSystem.IsLinux() && File.Exists("/dev/fuse"));
        Assert.StartsWith("/dev/shm/", Path.GetTempPath(), StringComparison.Ordinal);
        string address = Environment.GetEnvironmentVariable("CISTANAS_SMB3_E2E_ENDPOINT")
            ?? throw new InvalidOperationException("A disposable backend endpoint is required.");
        // Only a local disposable instance may be initialized by this fixture.
        var uri = new Uri(address, UriKind.Absolute);
        Assert.Equal("127.0.0.1", uri.Host);
        Assert.Equal("/", uri.PathAndQuery);
        Assert.Empty(uri.UserInfo);
        Assert.Empty(uri.Fragment);
        const string user = "admin";
        string password = Environment.GetEnvironmentVariable("CistaNas__Auth__DefaultAdminPassword")
            ?? throw new InvalidOperationException("A disposable admin password is required.");
        var transport = new TestTimingHandler();
        using var http = new HttpClient(transport) { BaseAddress = uri, Timeout = TimeSpan.FromSeconds(15) };
        using var setup = await http.PostAsJsonAsync("/api/v1/auth/setup", new { username = user, password });
        Assert.True(setup.IsSuccessStatusCode || setup.StatusCode == HttpStatusCode.Conflict, $"Setup HTTP {(int)setup.StatusCode}");
        var api = new CistaNasApiClient(http);
        api.SetToken(await api.LoginAsync(user, password));
        string volume = $"smb3-e2e-{Guid.NewGuid():N}";
        byte[] master = E2eeCrypto.GenerateMasterKey();
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] kek = E2eeCrypto.DeriveKek(user, password, salt, 1000);
        try
        {
            var (nonce, ct, tag) = E2eeCrypto.WrapMasterKey(master, kek);
            await api.CreateVolumeAsync(volume, user, nonce, ct, tag, salt, 1000, 4096);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(master);
            CryptographicOperations.ZeroMemory(kek);
        }

        await using var fileSystem = await MountService.OpenE2eeFileSystemAsync(volume, api, user, password, password);
        var state = Directory.CreateTempSubdirectory("cistanas-smb3-write-");
        var mount = state.CreateSubdirectory(Smb3SambaProfile.MountDirectory);
        await using var adapter = new E2eeFuseAdapter(fileSystem, new()
        {
            MountPoint = mount.FullName, CommitOnRelease = false,
        });
        Task loop = Task.Factory.StartNew(() => LinuxE2eeFuseMountHost.RunWritableSmbFixtureForeground(adapter, withSamba),
            CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        try
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            while (await LinuxFuseMountTests.RunCommandAsync("mountpoint", "-q", mount.FullName) != 0)
            {
                if (loop.IsCompleted)
                {
                    await loop;
                    throw new InvalidOperationException("FUSE exited before mounting.");
                }
                await Task.Delay(50, deadline.Token);
            }

            if (withSamba)
                await LinuxFuseMountTests.RunWithSambaAsync(mount, readOnly: false, async client =>
                {
                    await VerifyAsync(async (source, name) =>
                    {
                        var upload = await client("encrypt", "SMB3_11", "SMB3_11", $"put {source} {name}", false);
                        Assert.True(upload.Code == 0, upload.Output);
                    });
                });
            else if (adapterOnly)
                await VerifyAsync(async (source, name) =>
                {
                    var bytes = await File.ReadAllBytesAsync(source);
                    ulong handle = await adapter.OpenAsync(name, write: true, create: true, truncate: true);
                    try
                    {
                        await adapter.WriteAsync(handle, bytes, 0);
                        await adapter.FsyncAsync(handle);
                    }
                    finally { await adapter.ReleaseAsync(handle); }
                });
            else
                await VerifyAsync(async (source, name) =>
                {
                    var bytes = await File.ReadAllBytesAsync(source);
                    await using var stream = new FileStream(Path.Combine(mount.FullName, name), FileMode.Create,
                        FileAccess.Write, FileShare.Read, bufferSize: 1);
                    await stream.WriteAsync(bytes);
                    stream.Flush(flushToDisk: true);
                });

            async Task VerifyAsync(Func<string, string, Task> save)
            {
                const string name = "roundtrip.bin";
                long previousGeneration = 0;
                byte[]? committed = null;
                (int Size, bool Fail)[] cases = exerciseInterruptedWrite ? [(4097, false), (4095, true), (4095, false)] : [(4097, false), (4095, false)];
                foreach (var (size, fail) in cases)
                {
                    byte[] expected = RandomNumberGenerator.GetBytes(size);
                    string source = Path.Combine(state.FullName, "source.bin");
                    await File.WriteAllBytesAsync(source, expected);
                    var elapsed = System.Diagnostics.Stopwatch.StartNew();
                    IOException? failure = null;
                    transport.RejectChunkUploads = fail;
                    try { await save(source, name); }
                    catch (Exception ex) { failure = new IOException($"Save failed for {size} bytes (previous generation {previousGeneration}).", ex); }
                    finally { transport.RejectChunkUploads = false; }
                    if (!fail && failure is not null) throw failure;
                    var catalog = await api.ListEntriesAsync(volume);
                    var entry = Assert.Single(catalog.Files);
                    if (fail)
                    {
                        Assert.True(transport.RejectedChunkUploads > 0, "The run did not reach its injected failure.");
                        Assert.NotNull(failure);
                        Assert.Equal(previousGeneration, entry.ContentGeneration);
                        Assert.NotNull(committed);
                        expected = committed;
                    }
                    else
                    {
                        Assert.True(entry.ContentGeneration > previousGeneration);
                        previousGeneration = entry.ContentGeneration;
                        committed = expected;
                    }
                    Console.WriteLine($"Save scenario returned after {elapsed.Elapsed.TotalSeconds:F2}s for {size} bytes (injected failure: {fail}).");
                    // Fresh HTTP client and filesystem so no FUSE handle or cache can satisfy the read.
                    using var readHttp = new HttpClient(new TestTimingHandler()) { BaseAddress = uri, Timeout = TimeSpan.FromSeconds(15) };
                    var reader = new CistaNasApiClient(readHttp);
                    reader.SetToken(await reader.LoginAsync(user, password));
                    await using var readFs = await MountService.OpenE2eeFileSystemAsync(volume, reader, user, password, password);
                    var file = await readFs.OpenFileAsync(name);
                    try
                    {
                        Assert.Equal(expected.Length, file.Length);
                        byte[] actual = new byte[expected.Length];
                        Assert.Equal(expected.Length, await file.ReadAsync(actual, 0));
                        Assert.Equal(SHA256.HashData(expected), SHA256.HashData(actual));
                    }
                    finally { await file.CloseAsync(flush: false); }
                }
            }
        }
        finally
        {
            if (!loop.IsCompleted)
            {
                Assert.Equal(0, await LinuxFuseMountTests.RunCommandAsync("fusermount3", "-u", mount.FullName));
                await loop.WaitAsync(TimeSpan.FromSeconds(10));
            }
            if (await LinuxFuseMountTests.RunCommandAsync("mountpoint", "-q", mount.FullName) == 32)
                state.Delete(recursive: true);
        }
    }
}

internal sealed class TestTimingHandler() : DelegatingHandler(new HttpClientHandler())
{
    private volatile bool _rejectChunkUploads;
    private int _rejectedChunkUploads;
    public bool RejectChunkUploads { get => _rejectChunkUploads; set => _rejectChunkUploads = value; }
    public int RejectedChunkUploads => Volatile.Read(ref _rejectedChunkUploads);

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        var elapsed = System.Diagnostics.Stopwatch.StartNew();
        var segments = request.RequestUri!.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries);
        string operation = segments.Length >= 5 && segments[2] == "e2ee" ? segments[4] : segments.LastOrDefault() ?? "";
        try
        {
            if (RejectChunkUploads && operation == "upload-chunk" && request.Method == HttpMethod.Post)
            {
                Interlocked.Increment(ref _rejectedChunkUploads);
                return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
            }
            var reply = await base.SendAsync(request, ct);
            Console.WriteLine($"API {request.Method} {operation} {(int)reply.StatusCode} {elapsed.Elapsed.TotalMilliseconds:F0}ms");
            return reply;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"API {request.Method} {operation} {ex.GetType().Name} after {elapsed.Elapsed.TotalMilliseconds:F0}ms");
            throw;
        }
    }
}

internal sealed class DisposableSmb3BackendFactAttribute : FactAttribute
{
    public DisposableSmb3BackendFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("CISTANAS_TEST_DISPOSABLE_SMB3_BACKEND") != "1")
            Skip = "Requires isolated Samba/FUSE and a disposable CistaNAS backend on loopback.";
    }
}
