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
    private static async Task VerifyActualNamedKernelDeeperFileAsync(Uri origin, string ownerToken,
        Func<HttpClientHandler> handler, V8ContactIdentityCard card, V8SlotSignerPin pin,
        V8OwnOwnerVolume volume, byte[] volumePassword, byte[] signPassword,
        CancellationToken lifetime)
    {
        Assert.True(OperatingSystem.IsLinux() && File.Exists("/dev/fuse"));
        var runnerTemp = Environment.GetEnvironmentVariable("RUNNER_TEMP");
        Assert.False(string.IsNullOrWhiteSpace(runnerTemp));
        var state = Directory.CreateDirectory(Path.Combine(runnerTemp!, "qa-real-v8-named-fuse-" + Guid.NewGuid().ToString("N")));
        var mount = state.CreateSubdirectory("mount");
        mount.UnixFileMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
        string folder = Path.Combine(mount.FullName, "native-deeper-root");
        string parent = Path.Combine(folder, "native-deeper-child");
        string path = Path.Combine(parent, "payload.bin");
        byte[] first = Enumerable.Range(0, 4133).Select(i => (byte)(i * 17 + 5)).ToArray();
        byte[] latest = Enumerable.Range(0, 4133).Select(i => (byte)(i * 31 + 7)).ToArray();
        using var faults = new DropDeeperCreateReply(handler());
        try
        {
            await MountAsync(faults, async projection =>
            {
                Directory.CreateDirectory(folder);
                Directory.CreateDirectory(parent);
                Assert.True(Directory.Exists(parent));
                Assert.False(File.Exists(path));
                using (var handle = File.OpenHandle(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
                {
                    await RandomAccess.WriteAsync(handle, first.AsMemory(4094), 4094);
                    await RandomAccess.WriteAsync(handle, first.AsMemory(0, 4094), 0);
                    Assert.Empty(faults.Attempts);
                    faults.Arm();
                    Assert.Equal(-1, KernelDeeperFsync(handle));
                    Assert.Equal(5, Marshal.GetLastPInvokeError());
                    Assert.True(faults.Dropped);
                    Assert.Equal(0, KernelDeeperFsync(handle));
                    Assert.Equal(2, faults.Attempts.Count);
                    Assert.Equal(faults.Attempts[0], faults.Attempts[1]);
                    Console.WriteLine("QA_DEEPER_FILE_NATIVE_CREATE_FSYNC_REAL_200_REPLAY");
                }
                await WaitForRelease(projection);
                Assert.True(File.Exists(path));
                Assert.Equal(SHA256.HashData(first), SHA256.HashData(await File.ReadAllBytesAsync(path)));
                await WaitForRelease(projection);
                using (var handle = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                {
                    await RandomAccess.WriteAsync(handle, latest.AsMemory(4094), 4094);
                    await RandomAccess.WriteAsync(handle, latest.AsMemory(0, 4094), 0);
                    Assert.Equal(0, KernelDeeperFsync(handle));
                    Console.WriteLine("QA_DEEPER_FILE_NATIVE_EXISTING_OVERWRITE_FSYNC");
                }
                await WaitForRelease(projection);
            });
            using var fresh = handler();
            await MountAsync(fresh, async projection =>
            {
                Assert.Contains(path, Directory.GetFiles(parent));
                byte[] actual = await File.ReadAllBytesAsync(path);
                Assert.Equal(latest.Length, actual.Length);
                var digest = SHA256.HashData(actual);
                Assert.Equal(SHA256.HashData(latest), digest);
                await WaitForRelease(projection);
                Console.WriteLine($"QA_DEEPER_FILE_NATIVE_REMOUNT_4133_SHA {Convert.ToHexString(digest)}");
            });
        }
        finally
        {
            if (await DeeperFileToolAsync("mountpoint", "-q", mount.FullName) != 0)
                state.Delete(recursive: true);
        }

        async Task MountAsync(HttpMessageHandler transport, Func<V8FuseNamedProjection, Task> body)
        {
            using var mounted = new CistaNasV8SigningIdentityClient(origin, ownerToken, transport);
            var owner = mounted.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await mounted.GetOwnAsync()),
                volume.Scope.DeploymentId, pin);
            await using var adapter = await V8FuseVerifiedOwnerMount.OpenAsync(mount.FullName, true, mounted, owner,
                volume, card, BorrowVolume, _ => ValueTask.FromResult(signPassword.ToArray()), lifetime, allowRootMkdir: true, allowRootChildMkdir: true, allowDeeperFileCreate: true);
            var runner = Task.Factory.StartNew(() => LinuxE2eeFuseMountHost.RunWritableForeground(adapter.Projection),
                CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            try
            {
                for (int i = 0; await DeeperFileToolAsync("mountpoint", "-q", mount.FullName) != 0; i++)
                {
                    if (runner.IsCompleted) { await runner; throw new IOException("FUSE exited before mounting."); }
                    if (i >= 100) throw new TimeoutException("FUSE did not mount.");
                    await Task.Delay(100);
                }
                Console.WriteLine("QA_DEEPER_FILE_ACTUAL_KERNEL_MOUNT");
                await body(adapter.Projection);
            }
            finally
            {
                if (await DeeperFileToolAsync("mountpoint", "-q", mount.FullName) == 0)
                    Assert.Equal(0, await DeeperFileToolAsync("fusermount3", "-u", mount.FullName));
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

    private static async Task<int> DeeperFileToolAsync(string path, params string[] args)
    {
        var info = new ProcessStartInfo(path) { UseShellExecute = false };
        foreach (var arg in args) info.ArgumentList.Add(arg);
        using var process = Process.Start(info) ?? throw new IOException("Could not start the kernel mount helper.");
        await process.WaitForExitAsync();
        return process.ExitCode;
    }

    [DllImport("libc", EntryPoint = "fsync", SetLastError = true)]
    private static extern int KernelDeeperFsync(SafeFileHandle handle);

    private sealed class DropDeeperCreateReply(HttpMessageHandler handler) : DelegatingHandler(handler)
    {
        private int _armed;
        private readonly List<(string Path, string BodyDigest)> _history = [];
        internal IReadOnlyList<(string Path, string BodyDigest)> Attempts { get { lock (_history) return _history.ToArray(); } }
        internal bool Dropped { get; private set; }
        internal void Arm() => Interlocked.Exchange(ref _armed, 1);
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            string path = request.RequestUri!.AbsolutePath;
            bool selected = request.Method == HttpMethod.Post && path.Contains("/named-deeper-saves/", StringComparison.Ordinal)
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
