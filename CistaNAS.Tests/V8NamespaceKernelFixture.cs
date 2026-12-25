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
    private static async Task VerifyActualNamedKernelOverwriteAsync(Uri origin, string ownerToken,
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
        string path = Path.Combine(mount.FullName, "資料", "private-note.txt");
        var expected = previous.ToArray();
        expected[4095] = 222; expected[4096] = 233; expected[4097] = 244;
        using var faults = new DropNamedCommitReply(handler());
        try
        {
            await MountAsync(faults, async projection =>
            {
                Assert.Equal(SHA256.HashData(previous), SHA256.HashData(await File.ReadAllBytesAsync(path)));
                for (int i = 0; projection.HasActiveHandle && i < 100; i++) await Task.Delay(20);
                Assert.False(projection.HasActiveHandle);
                using var handle = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
                Assert.Equal(expected.Length, RandomAccess.GetLength(handle));
                await RandomAccess.WriteAsync(handle, expected.AsMemory(4095, 3), 4095);
                Assert.Empty(faults.Attempts);
                faults.Arm();
                Assert.Equal(-1, KernelFsync(handle));
                Assert.Equal(5, Marshal.GetLastPInvokeError());
                Assert.True(faults.Dropped);
                Console.WriteLine("QA_NAMED_FUSE_KERNEL_FSYNC_LOST_REAL_200");
                Assert.Equal(0, KernelFsync(handle));
                Assert.Equal(0, KernelFsync(handle));
                Assert.Equal(2, faults.Attempts.Count);
                Assert.Equal(faults.Attempts[0], faults.Attempts[1]);
                Assert.NotEmpty(faults.Attempts[0].BodyDigest);
            });
            using var fresh = handler();
            await MountAsync(fresh, async _ =>
            {
                byte[] bytes = await File.ReadAllBytesAsync(path);
                Assert.Equal(4133, bytes.Length);
                var hash = SHA256.HashData(bytes);
                Assert.Equal(SHA256.HashData(expected), hash);
                Console.WriteLine($"QA_NAMED_FUSE_NATIVE_REMOUNT_4133_SHA256 {Convert.ToHexString(hash)}");
            });
        }
        finally
        {
            if (await ToolAsync("mountpoint", "-q", mount.FullName) != 0)
                state.Delete(recursive: true);
        }

        async Task MountAsync(HttpMessageHandler transport, Func<V8FuseNamedProjection, Task> body)
        {
            using var mounted = new CistaNasV8SigningIdentityClient(origin, ownerToken, transport);
            var owner = mounted.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await mounted.GetOwnAsync()),
                volume.Scope.DeploymentId, pin);
            await using var adapter = await V8FuseVerifiedOwnerMount.OpenAsync(mount.FullName, true, mounted, owner,
                volume, card, BorrowVolume, _ => ValueTask.FromResult(signPassword.ToArray()), lifetime);
            var runner = Task.Factory.StartNew(() => LinuxE2eeFuseMountHost.RunWritableForeground(adapter.Projection),
                CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            try
            {
                for (int i = 0; await ToolAsync("mountpoint", "-q", mount.FullName) != 0; i++)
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
                if (await ToolAsync("mountpoint", "-q", mount.FullName) == 0)
                    Assert.Equal(0, await ToolAsync("fusermount3", "-u", mount.FullName));
                await runner.WaitAsync(TimeSpan.FromSeconds(20));
            }
        }

        ValueTask<byte[]> BorrowVolume(CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            return ValueTask.FromResult(volumePassword.ToArray());
        }
    }

    private static async Task<int> ToolAsync(string path, params string[] args)
    {
        var info = new ProcessStartInfo(path) { UseShellExecute = false };
        foreach (var arg in args) info.ArgumentList.Add(arg);
        using var process = Process.Start(info) ?? throw new IOException("Could not start the kernel mount helper.");
        await process.WaitForExitAsync();
        return process.ExitCode;
    }

    [DllImport("libc", EntryPoint = "fsync", SetLastError = true)]
    private static extern int KernelFsync(SafeFileHandle handle);

    private sealed class DropNamedCommitReply(HttpMessageHandler handler) : DelegatingHandler(handler)
    {
        private int _armed;
        private readonly List<(string Path, string BodyDigest)> _history = [];
        internal IReadOnlyList<(string Path, string BodyDigest)> Attempts { get { lock (_history) return _history.ToArray(); } }
        internal bool Dropped { get; private set; }
        internal void Arm() => Interlocked.Exchange(ref _armed, 1);
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            string path = request.RequestUri!.AbsolutePath;
            bool selected = request.Method == HttpMethod.Post && path.Contains("/signed-saves/", StringComparison.Ordinal)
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
