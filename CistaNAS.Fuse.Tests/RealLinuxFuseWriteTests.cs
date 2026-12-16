using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Runtime.InteropServices;
using CistaNAS.Client.Api;
using CistaNAS.Client.Services;
using CistaNAS.FileSystem;
using CistaNAS.FileSystem.Fuse;
using CistaNAS.Shared.Crypto;

namespace CistaNAS.Fuse.Tests;

[Collection("Linux kernel mounts")]
public sealed class RealLinuxFuseWriteTests
{
    [DisposableFuseBackendFact]
    [Trait("Category", "RequiresDisposableFuseBackend")]
    public async Task NativeFuseCreateShortenFailAndRetryWithIndependentReadback()
    {
        Assert.True(OperatingSystem.IsLinux() && File.Exists("/dev/fuse"));
        Assert.StartsWith("/dev/shm/", Path.GetTempPath(), StringComparison.Ordinal);
        string address = Environment.GetEnvironmentVariable("CISTANAS_FUSE_E2E_ENDPOINT")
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
        using var http = new HttpClient(transport) { BaseAddress = uri, Timeout = FuseRequestTimeout.ForMount(writable: true, writableOverride: null) };
        using var setup = await http.PostAsJsonAsync("/api/v1/auth/setup", new { username = user, password });
        Assert.True(setup.IsSuccessStatusCode || setup.StatusCode == HttpStatusCode.Conflict, $"Setup HTTP {(int)setup.StatusCode}");
        var api = new CistaNasApiClient(http);
        api.SetToken(await api.LoginAsync(user, password));
        string volume = $"fuse-e2e-{Guid.NewGuid():N}";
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
        var state = Directory.CreateTempSubdirectory("cistanas-fuse-write-");
        var mount = state.CreateSubdirectory("mount");
        await using var adapter = new E2eeFuseAdapter(fileSystem, new()
        {
            MountPoint = mount.FullName, CommitOnRelease = false,
        });
        Task loop = Task.Factory.StartNew(() => LinuxE2eeFuseMountHost.RunWritableForeground(adapter),
            CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        try
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            while (await ExecAsync("mountpoint", "-q", mount.FullName) != 0)
            {
                if (loop.IsCompleted)
                {
                    await loop;
                    throw new InvalidOperationException("FUSE exited before mounting.");
                }
                await Task.Delay(50, deadline.Token);
            }

            await VerifyAsync(async (source, name, flush) =>
            {
                var bytes = await File.ReadAllBytesAsync(source);
                string target = Path.Combine(mount.FullName, name);
                if (!flush)
                {
                    using var handle = File.OpenHandle(target, FileMode.CreateNew, FileAccess.Write, FileShare.Read);
                    await RandomAccess.WriteAsync(handle, bytes, 0);
                    int fd = handle.DangerousGetHandle().ToInt32();
                    // SafeFileHandle.Dispose ignores close(2) failures. Check the
                    // actual POSIX result instead, including FUSE's FLUSH status.
                    handle.SetHandleAsInvalid();
                    if (NativeClose(fd) != 0)
                        throw new IOException($"close(2) failed with errno {Marshal.GetLastPInvokeError()}.");
                    return;
                }
                bool exists = File.Exists(target);
                await using var stream = new FileStream(target,
                    exists ? FileMode.Open : FileMode.CreateNew, FileAccess.Write, FileShare.Read, bufferSize: 1);
                if (exists) stream.SetLength(0);
                await stream.WriteAsync(bytes);
                stream.Flush(flushToDisk: false);
                // A .NET 10 Unix fsync bug can drop EIO (dotnet/runtime#135201).
                if (NativeFsync(stream.SafeFileHandle) != 0)
                    throw new IOException($"fsync(2) failed with errno {Marshal.GetLastPInvokeError()}.");
            });

            async Task VerifyAsync(Func<string, string, bool, Task> save)
            {
                const string name = "roundtrip.bin";
                long previousGeneration = 0;
                byte[]? committed = null;
                (int Size, bool Fail, bool Flush)[] cases = [(4097, false, false), (4095, false, true), (4094, true, true), (4094, false, true)];
                foreach (var (size, fail, flush) in cases)
                {
                    byte[] expected = RandomNumberGenerator.GetBytes(size);
                    string source = Path.Combine(state.FullName, "source.bin");
                    await File.WriteAllBytesAsync(source, expected);
                    var elapsed = System.Diagnostics.Stopwatch.StartNew();
                    IOException? failure = null;
                    transport.RejectChunkUploads = fail;
                    try { await save(source, name, flush); }
                    catch (Exception ex) { failure = new IOException($"Save failed for {size} bytes (previous generation {previousGeneration}).", ex); }
                    finally { transport.RejectChunkUploads = false; }
                    if (!fail && failure is not null) throw failure;
                    var catalog = await api.ListEntriesAsync(volume);
                    var entry = Assert.Single(catalog.Files);
                    if (fail)
                    {
                        Assert.True(transport.RejectedChunkUploads > 0, "The run did not reach its injected failure.");
                        Assert.NotNull(failure);
                        Assert.Equal("fsync(2) failed with errno 5.", failure.InnerException?.Message);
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
                    using var readHttp = new HttpClient(new TestTimingHandler()) { BaseAddress = uri, Timeout = FuseRequestTimeout.ForMount(writable: false, writableOverride: null) };
                    var reader = new CistaNasApiClient(readHttp);
                    reader.SetToken(await reader.LoginAsync(user, password));
                    await using var readFs = await MountService.OpenE2eeFileSystemAsync(volume, reader, user, password, password);
                    var file = await readFs.OpenFileAsync(name);
                    try
                    {
                        Assert.Equal(expected.Length, file.Length);
                        byte[] actual = new byte[expected.Length];
                        Assert.Equal(expected.Length, await file.ReadAsync(actual, 0));
                        byte[] hash = SHA256.HashData(actual);
                        Assert.Equal(SHA256.HashData(expected), hash);
                        Console.WriteLine($"Independent readback: {actual.Length} bytes SHA-256 {Convert.ToHexString(hash)}.");
                    }
                    finally { await file.CloseAsync(flush: false); }
                }
            }
        }
        finally
        {
            if (!loop.IsCompleted)
            {
                Assert.Equal(0, await ExecAsync("fusermount3", "-u", mount.FullName));
                await loop.WaitAsync(TimeSpan.FromSeconds(10));
            }
            if (await ExecAsync("mountpoint", "-q", mount.FullName) == 32)
                state.Delete(recursive: true);
        }
    }
    [DllImport("libc", EntryPoint = "close", SetLastError = true)]
    private static extern int NativeClose(int fd);

    [DllImport("libc", EntryPoint = "fsync", SetLastError = true)]
    private static extern int NativeFsync(Microsoft.Win32.SafeHandles.SafeFileHandle fd);

    private static async Task<int> ExecAsync(string name, params string[] args)
    {
        var info = new System.Diagnostics.ProcessStartInfo(name) { UseShellExecute = false };
        foreach (var arg in args) info.ArgumentList.Add(arg);
        using var child = System.Diagnostics.Process.Start(info)!;
        await child.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(4));
        return child.ExitCode;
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

internal sealed class DisposableFuseBackendFactAttribute : FactAttribute
{
    public DisposableFuseBackendFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("CISTANAS_TEST_DISPOSABLE_FUSE_BACKEND") != "1")
            Skip = "Requires isolated Linux FUSE and a disposable CistaNAS backend on loopback.";
    }
}
