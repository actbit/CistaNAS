using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using CistaNAS.Client.Api;
using CistaNAS.FileSystem.Fuse;
using CistaNAS.Shared.Crypto.V8;
using Microsoft.Win32.SafeHandles;

namespace CistaNAS.Tests;

public sealed partial class V8OwnerVolumeEndpointTests
{
    private static async Task VerifyActualNamedKernelCreateAsync(Uri origin, string ownerToken,
        Func<HttpClientHandler> handler, V8ContactIdentityCard card, V8SlotSignerPin pin,
        V8OwnOwnerVolume volume, byte[] volumePassword, byte[] signPassword, byte[] previous,
        CancellationToken lifetime)
    {
        Assert.True(OperatingSystem.IsLinux() && File.Exists("/dev/fuse"));
        var runnerTemp = Environment.GetEnvironmentVariable("RUNNER_TEMP");
        Assert.False(string.IsNullOrWhiteSpace(runnerTemp));
        var state = Directory.CreateDirectory(Path.Combine(runnerTemp!, "qa-real-v8-named-fuse-" + Guid.NewGuid().ToString("N")));
        var mount = state.CreateSubdirectory("mount");
        mount.UnixFileMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
        string path = Path.Combine(mount.FullName, "created.bin");
        string empty = Path.Combine(mount.FullName, "empty.bin");
        string original = Path.Combine(mount.FullName, "資料", "private-note.txt");
        byte[] expected = Enumerable.Range(0, 4097).Select(i => (byte)(i * 31 + 7)).ToArray();
        using var faults = new DropRootCreateReply(handler());
        try
        {
            await MountAsync(faults, async projection =>
            {
                Assert.Equal(SHA256.HashData(previous), SHA256.HashData(await File.ReadAllBytesAsync(original)));
                await WaitForRelease(projection);
                Assert.False(File.Exists(path));
                Console.WriteLine("QA_ROOT_BEFORE_KERNEL_CREATE");
                using (var handle = File.OpenHandle(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
                {
                    Console.WriteLine("QA_ROOT_AFTER_KERNEL_CREATE");
                    await RandomAccess.WriteAsync(handle, expected.AsMemory(4095, 2), 4095);
                    await RandomAccess.WriteAsync(handle, expected.AsMemory(0, 4095), 0);
                    Assert.Empty(faults.Attempts);
                    Console.WriteLine("QA_ROOT_BEFORE_KERNEL_FSYNC");
                    faults.Arm();
                    Assert.Equal(-1, KernelCreateFsync(handle));
                    Assert.Equal(5, Marshal.GetLastPInvokeError());
                    Assert.True(faults.Dropped);
                    Console.WriteLine("QA_FUSE_ROOT_CREATE_FSYNC_LOST_REAL_200");
                    Assert.Equal(0, KernelCreateFsync(handle));
                    Assert.Equal(0, KernelCreateFsync(handle));
                    Assert.Equal(2, faults.Attempts.Count);
                    Assert.Equal(faults.Attempts[0], faults.Attempts[1]);
                    Assert.NotEmpty(faults.Attempts[0].BodyDigest);
                }
                await WaitForRelease(projection);
                Assert.Equal(SHA256.HashData(expected), SHA256.HashData(await File.ReadAllBytesAsync(path)));
                await WaitForRelease(projection);
                Console.WriteLine("QA_ROOT_BEFORE_EMPTY_CREATE");
                using (var handle = File.OpenHandle(empty, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    // A new handle is dirty even with no Write; its first fsync publishes an authenticated empty file.
                    Assert.Equal(0, KernelCreateFsync(handle));
                    Assert.Equal(0, RandomAccess.GetLength(handle));
                }
                await WaitForRelease(projection);
                Assert.Equal(3, faults.Attempts.Count);
                Assert.NotEqual(faults.Attempts[0].Path, faults.Attempts[2].Path);
            });
            using var fresh = handler();
            await MountAsync(fresh, async projection =>
            {
                byte[] bytes = await File.ReadAllBytesAsync(path);
                Assert.Equal(4097, bytes.Length);
                var hash = SHA256.HashData(bytes);
                Assert.Equal(SHA256.HashData(expected), hash);
                await WaitForRelease(projection);
                Assert.Empty(await File.ReadAllBytesAsync(empty));
                Console.WriteLine($"QA_FUSE_ROOT_CREATE_REMOUNT_4097_SHA256 {Convert.ToHexString(hash)}");
                Console.WriteLine($"QA_FUSE_ROOT_CREATE_UNTOUCHED_EMPTY_SHA256 {Convert.ToHexString(SHA256.HashData(Array.Empty<byte>()))}");
            });
        }
        finally
        {
            if (await CreateToolAsync("mountpoint", "-q", mount.FullName) != 0)
                state.Delete(recursive: true);
        }

        async Task MountAsync(HttpMessageHandler transport, Func<V8FuseNamedProjection, Task> body)
        {
            using var mounted = new CistaNasV8SigningIdentityClient(origin, ownerToken, transport);
            var owner = mounted.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await mounted.GetOwnAsync()),
                volume.Scope.DeploymentId, pin);
            await using var adapter = await V8FuseVerifiedOwnerMount.OpenAsync(mount.FullName, true, mounted, owner,
                volume, card, BorrowVolume, _ => ValueTask.FromResult(signPassword.ToArray()), lifetime, allowRootCreate: true);
            var runner = Task.Factory.StartNew(() => LinuxE2eeFuseMountHost.RunWritableForeground(adapter.Projection),
                CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            try
            {
                for (int i = 0; await CreateToolAsync("mountpoint", "-q", mount.FullName) != 0; i++)
                {
                    if (runner.IsCompleted) { await runner; throw new IOException("FUSE exited before mounting."); }
                    if (i >= 100) throw new TimeoutException("FUSE did not mount.");
                    await Task.Delay(100);
                }
                Console.WriteLine("QA_NAMED_FUSE_ACTUAL_KERNEL_MOUNT");
                await body(adapter.Projection);
            }
            finally
            {
                if (await CreateToolAsync("mountpoint", "-q", mount.FullName) == 0)
                    Assert.Equal(0, await CreateToolAsync("fusermount3", "-u", mount.FullName));
                await runner.WaitAsync(TimeSpan.FromSeconds(20));
            }
        }

        static async Task WaitForRelease(V8FuseNamedProjection projection)
        {
            for (int i = 0; projection.HasActiveHandle && i < 100; i++) await Task.Delay(20);
            Assert.False(projection.HasActiveHandle);
        }

        ValueTask<byte[]> BorrowVolume(CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            return ValueTask.FromResult(volumePassword.ToArray());
        }
    }

    private static async Task<int> CreateToolAsync(string path, params string[] args)
    {
        var info = new ProcessStartInfo(path) { UseShellExecute = false };
        foreach (var arg in args) info.ArgumentList.Add(arg);
        using var process = Process.Start(info) ?? throw new IOException("Could not start the kernel mount helper.");
        await process.WaitForExitAsync();
        return process.ExitCode;
    }

    [DllImport("libc", EntryPoint = "fsync", SetLastError = true)]
    private static extern int KernelCreateFsync(SafeFileHandle handle);

    private sealed class DropRootCreateReply(HttpMessageHandler handler) : DelegatingHandler(handler)
    {
        private int _armed;
        private readonly List<(string Path, string BodyDigest)> _history = [];
        internal IReadOnlyList<(string Path, string BodyDigest)> Attempts { get { lock (_history) return _history.ToArray(); } }
        internal bool Dropped { get; private set; }
        internal void Arm() => Interlocked.Exchange(ref _armed, 1);
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            string path = request.RequestUri!.AbsolutePath;
            bool selected = request.Method == HttpMethod.Post && path.Contains("/named-saves/", StringComparison.Ordinal)
                && path.EndsWith("/commit", StringComparison.Ordinal);
            if (selected)
            {
                string digest = Convert.ToHexString(SHA256.HashData(await request.Content!.ReadAsByteArrayAsync(ct)));
                lock (_history) _history.Add((path, digest));
            }
            var response = await base.SendAsync(request, ct);
            if (!selected || Interlocked.Exchange(ref _armed, 0) != 1)
                return response;
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Dropped = true;
            response.Dispose();
            throw new HttpRequestException("Intentionally discarded actual successful synthetic fixture commit.");
        }
    }
}
