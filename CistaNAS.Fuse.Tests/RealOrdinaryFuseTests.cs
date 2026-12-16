using System.Net;
using System.Net.Http.Json;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using CistaNAS.Client.Api;
using CistaNAS.FileSystem.Fuse;

namespace CistaNAS.Fuse.Tests;

[Collection("Linux kernel mounts")]
public sealed class RealOrdinaryFuseTests
{
    [DisposableFuseBackendFact]
    public Task NativeOrdinaryEmptyCreateConflictsAndGenerationCheckedWrites()
        => CheckOrdinaryWritesAsync(encrypted: false);

    [DisposableFuseBackendFact]
    public Task NativeServerEncryptedEmptyCreateConflictsAndGenerationCheckedWrites()
        => CheckOrdinaryWritesAsync(encrypted: true);

    private static async Task CheckOrdinaryWritesAsync(bool encrypted)
    {
        var endpoint = new Uri(Environment.GetEnvironmentVariable("CISTANAS_FUSE_E2E_ENDPOINT")!);
        Assert.Equal("127.0.0.1", endpoint.Host);
        Assert.Empty(endpoint.UserInfo);
        Assert.Empty(endpoint.Query);
        Assert.Empty(endpoint.Fragment);
        Assert.Equal("/", endpoint.AbsolutePath);
        Assert.StartsWith("/dev/shm/", Path.GetTempPath(), StringComparison.Ordinal);
        string password = Environment.GetEnvironmentVariable("CistaNas__Auth__DefaultAdminPassword")!;
        using var http = new HttpClient { BaseAddress = endpoint, Timeout = FuseRequestTimeout.ForMount(true, null) };
        using var setup = await http.PostAsJsonAsync("/api/v1/auth/setup", new { username = "admin", password });
        Assert.True(setup.IsSuccessStatusCode || setup.StatusCode == HttpStatusCode.Conflict);
        var api = new CistaNasApiClient(http);
        api.SetToken(await api.LoginAsync("admin", password));
        using var reader = new HttpClient { BaseAddress = endpoint, Timeout = FuseRequestTimeout.ForMount(false, null) };
        var independentApi = new CistaNasApiClient(reader);
        independentApi.SetToken(await independentApi.LoginAsync("admin", password));

        string volume = $"fuse-ordinary-{Guid.NewGuid():N}";
        string? volumePassword = encrypted ? Convert.ToHexString(RandomNumberGenerator.GetBytes(16)) : null;
        var created = await api.CreateVolumeAsync(volume, "admin", volumePassword, encrypted: encrypted);
        Assert.Equal(encrypted, created.Encrypted);
        if (!created.IsMounted) await api.MountVolumeAsync(volume, volumePassword ?? "");
        var root = Directory.CreateTempSubdirectory("cistanas-fuse-ordinary-");
        var mount = root.CreateSubdirectory("mount");
        const string name = "file.bin";
        string path = Path.Combine(mount.FullName, name);
        await using var fs = new OrdinaryFuseAdapter(api, volume, mount.FullName);
        var loop = Task.Factory.StartNew(() => LinuxE2eeFuseMountHost.RunWritableForeground(fs),
            CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        try
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            while (await Run("mountpoint", "-q", mount.FullName) != 0)
            {
                if (loop.IsCompleted) { await loop; throw new IOException("FUSE did not mount."); }
                await Task.Delay(50, deadline.Token);
            }
            // Close of a new, empty descriptor must publish an empty file.
            using (var zero = File.OpenHandle(path, FileMode.CreateNew, FileAccess.Write, FileShare.Read))
            {
                int fd = zero.DangerousGetHandle().ToInt32();
                zero.SetHandleAsInvalid();
                Assert.Equal(0, NativeClose(fd));
            }
            await CheckAsync([]);
            using (var first = File.OpenHandle(path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite))
            using (var stale = File.OpenHandle(path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite))
            {
                RandomAccess.Write(first, new byte[] { 1, 2, 3 }, 0);
                Assert.Equal(0, NativeSync(first));
                RandomAccess.Write(stale, new byte[] { 7, 8 }, 0);
                int failure = NativeSync(stale);
                int errno = Marshal.GetLastPInvokeError();
                Assert.Equal(-1, failure);
                Assert.Equal(16, errno); // EBUSY: stale generation, not a generic successful flush.
            }
            await CheckAsync([1, 2, 3]);
            using (var retry = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite, FileShare.Read))
            {
                Assert.Equal(0, NativeTruncate(retry, 1));
                RandomAccess.Write(retry, new byte[] { 42 }, 0);
                Assert.Equal(0, NativeSync(retry));
            }
            await CheckAsync([42]);
        }
        finally
        {
            if (!loop.IsCompleted)
            {
                Assert.Equal(0, await Run("fusermount3", "-u", mount.FullName));
                await loop.WaitAsync(TimeSpan.FromSeconds(10));
            }
            root.Delete(recursive: true);
        }

        async Task CheckAsync(byte[] expected)
        {
            byte[] actual = await CistaNasApiClientFiles.DownloadFileAsync(independentApi, volume, name);
            Assert.Equal(expected.Length, actual.Length);
            Assert.Equal(SHA256.HashData(expected), SHA256.HashData(actual));
            Console.WriteLine($"Independent ordinary SHA-256, {actual.Length} bytes: {Convert.ToHexString(SHA256.HashData(actual))}.");
        }
    }

    private static async Task<int> Run(string command, params string[] args)
    {
        var start = new System.Diagnostics.ProcessStartInfo(command) { UseShellExecute = false };
        foreach (var arg in args) start.ArgumentList.Add(arg);
        using var process = System.Diagnostics.Process.Start(start)!;
        await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
        return process.ExitCode;
    }

    [DllImport("libc", EntryPoint = "close", SetLastError = true)]
    private static extern int NativeClose(int fd);
    [DllImport("libc", EntryPoint = "fsync", SetLastError = true)]
    private static extern int NativeSync(Microsoft.Win32.SafeHandles.SafeFileHandle fd);
    [DllImport("libc", EntryPoint = "ftruncate", SetLastError = true)]
    private static extern int NativeTruncate(Microsoft.Win32.SafeHandles.SafeFileHandle fd, long size);
}
