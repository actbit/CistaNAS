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
    private static async Task VerifyActualNamedKernelRenameAsync(Uri origin, string ownerToken,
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
        string original = Path.Combine(mount.FullName, "created.bin");
        string occupied = Path.Combine(mount.FullName, "empty.bin");
        string path = Path.Combine(mount.FullName, "moved.bin");
        byte[] expected = Enumerable.Range(0, 4097).Select(i => (byte)(i * 31 + 7)).ToArray();
        using var faults = new DropRenameReply(handler());
        try
        {
            await MountAsync(faults, async projection =>
            {
                Assert.True(File.Exists(original) && File.Exists(occupied));
                Assert.False(File.Exists(path));
                Assert.Equal(-1, KernelRenameAt2(-100, original, -100, occupied, 1));
                Assert.Equal(17, Marshal.GetLastPInvokeError()); // EEXIST
                Assert.True(File.Exists(original) && File.Exists(occupied));
                Assert.Empty(faults.Attempts);
                Console.WriteLine("QA_RENAME_NATIVE_NO_REPLACE_EEXIST");
                faults.Arm();
                Console.WriteLine("QA_RENAME_NATIVE_BEFORE_SYSCALL");
                int result = KernelRenameAt2(-100, original, -100, path, 1);
                int error = Marshal.GetLastPInvokeError();
                Console.WriteLine($"QA_RENAME_NATIVE_SYSCALL_RETURN {result}/{error}");
                Assert.Equal(0, result);
                Assert.True(faults.Dropped);
                Assert.Equal(2, faults.Attempts.Count);
                Assert.Equal(faults.Attempts[0], faults.Attempts[1]);
                Assert.False(File.Exists(original));
                Assert.True(File.Exists(path));
                Assert.Equal(SHA256.HashData(expected), SHA256.HashData(await File.ReadAllBytesAsync(path)));
                await WaitForRelease(projection);
                Console.WriteLine("QA_RENAME_NATIVE_REAL_201_REPLAY_SAME_BODY");
            });
            using var fresh = handler();
            await MountAsync(fresh, async projection =>
            {
                Assert.False(File.Exists(original));
                byte[] bytes = await File.ReadAllBytesAsync(path);
                Assert.Equal(expected.Length, bytes.Length);
                byte[] hash = SHA256.HashData(bytes);
                Assert.Equal(SHA256.HashData(expected), hash);
                await WaitForRelease(projection);
                Assert.Empty(await File.ReadAllBytesAsync(occupied));
                Console.WriteLine($"QA_RENAME_NATIVE_REMOUNT_4097_SHA {Convert.ToHexString(hash)}");
            });
        }
        finally
        {
            if (await RenameToolAsync("mountpoint", "-q", mount.FullName) != 0)
                state.Delete(recursive: true);
        }

        async Task MountAsync(HttpMessageHandler transport, Func<V8FuseNamedProjection, Task> body)
        {
            using var mounted = new CistaNasV8SigningIdentityClient(origin, ownerToken, transport);
            var owner = mounted.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await mounted.GetOwnAsync()),
                volume.Scope.DeploymentId, pin);
            await using var adapter = await V8FuseVerifiedOwnerMount.OpenAsync(mount.FullName, true, mounted, owner,
                volume, card, BorrowVolume, _ => ValueTask.FromResult(signPassword.ToArray()), lifetime, allowRootRenameWithoutReplacement: true);
            var runner = Task.Factory.StartNew(() => LinuxE2eeFuseMountHost.RunWritableForeground(adapter.Projection),
                CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            try
            {
                for (int i = 0; await RenameToolAsync("mountpoint", "-q", mount.FullName) != 0; i++)
                {
                    if (runner.IsCompleted) { await runner; throw new IOException("FUSE exited before mounting."); }
                    if (i >= 100) throw new TimeoutException("FUSE did not mount.");
                    await Task.Delay(100);
                }
                Console.WriteLine("QA_RENAME_ACTUAL_KERNEL_MOUNT");
                await body(adapter.Projection);
            }
            finally
            {
                if (await RenameToolAsync("mountpoint", "-q", mount.FullName) == 0)
                    Assert.Equal(0, await RenameToolAsync("fusermount3", "-u", mount.FullName));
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

    [DllImport("libc", EntryPoint = "renameat2", SetLastError = true)]
    private static extern int KernelRenameAt2(int oldDir,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string oldPath, int newDir,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string newPath, uint flags);

    private static async Task<int> RenameToolAsync(string path, params string[] args)
    {
        var info = new ProcessStartInfo(path) { UseShellExecute = false };
        foreach (var arg in args) info.ArgumentList.Add(arg);
        using var process = Process.Start(info) ?? throw new IOException("Could not start the kernel mount helper.");
        await process.WaitForExitAsync();
        return process.ExitCode;
    }

    private sealed class DropRenameReply(HttpMessageHandler handler) : DelegatingHandler(handler)
    {
        private int _armed;
        private readonly List<(string Path, string BodyDigest)> _history = [];
        internal IReadOnlyList<(string Path, string BodyDigest)> Attempts { get { lock (_history) return _history.ToArray(); } }
        internal bool Dropped { get; private set; }
        internal void Arm() => Interlocked.Exchange(ref _armed, 1);
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            string path = request.RequestUri!.AbsolutePath;
            bool selected = request.Method == HttpMethod.Post && path.EndsWith("/namespace/root-renames", StringComparison.Ordinal);
            if (selected)
            {
                string digest = Convert.ToHexString(SHA256.HashData(await request.Content!.ReadAsByteArrayAsync(ct)));
                lock (_history) _history.Add((path, digest));
            }
            var response = await base.SendAsync(request, ct);
            if (!selected || Interlocked.Exchange(ref _armed, 0) != 1)
                return response;
            Assert.Equal(HttpStatusCode.Created, response.StatusCode);
            Dropped = true;
            response.Dispose();
            throw new HttpRequestException("Intentionally discarded actual successful synthetic fixture commit.");
        }
    }
}
