using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using CistaNAS.FileSystem.Fuse;
using Microsoft.Win32.SafeHandles;

namespace CistaNAS.Fuse.Tests;

[Collection("Linux kernel mounts")]
public sealed class RealV8FuseCoordinatorKernelTests
{
    [Fact]
    public async Task QualifyCallbackTableWithoutMounting()
    {
        if (Environment.GetEnvironmentVariable("CISTANAS_QA_EXACT_FUSE_BRIDGE") is not { Length: > 0 } bridge) return;
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException();
        using var login = new CancellationTokenSource();
        byte[] synthetic = System.Text.Encoding.ASCII.GetBytes("managed-fuse-callbacks");
        await using var adapter = new V8FuseFixtureBackend("/unused-native-no-mount-qa",
            () => (1L, synthetic.LongLength), (_, _) => Task.FromResult(new V8FuseWriteCoordinator(
                64, synthetic, 1, login.Token, (_, _, _, _) => throw new InvalidOperationException("No writes."))));
        using var operations = new LinuxE2eeFuseOperations(adapter, directIo: true);
        bool seen = false;
        int result = global::FuseDotNet.Fuse.RunHeaderDerivedReadOnly(operations, bridge,
            "/unused-native-no-mount-qa", -1, () => { seen = true; Console.Error.WriteLine("FUSE_ABI managed-callback"); });
        Assert.Equal(0, result);
        Assert.True(seen);
    }

    [KernelFuseFact]
    [Trait("Category", "RequiresKernelFuse")]
    public async Task HeaderDerivedBridgeUsesTheManagedCallbackFactory()
    {
        if (Environment.GetEnvironmentVariable("CISTANAS_QA_EXACT_FUSE_BRIDGE") is not { Length: > 0 } bridge) return;
        var root = Directory.CreateTempSubdirectory("cistanas-managed-native-session-");
        var mount = root.CreateSubdirectory("mount");
        byte[] expected = Enumerable.Range(0, 4133).Select(i => (byte)(i * 37 + 11)).ToArray();
        try
        {
            for (int cycle = 0; cycle < 2; cycle++)
            {
                using var login = new CancellationTokenSource();
                using var stop = new SafeFileHandle((nint)EventFd(0, 0x80800), ownsHandle: true);
                Assert.False(stop.IsInvalid);
                await using var adapter = new V8FuseFixtureBackend(mount.FullName,
                    () => (1L, expected.LongLength), (_, _) => Task.FromResult(new V8FuseWriteCoordinator(
                        8192, expected, 1, login.Token,
                        (_, _, _, _) => throw new InvalidOperationException("Read-only fixture may not publish."))));
                using var operations = new LinuxE2eeFuseOperations(adapter, directIo: true);
                var attached = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                Task<int> result = Task.Factory.StartNew(() =>
                    global::FuseDotNet.Fuse.RunHeaderDerivedReadOnly(operations, bridge, mount.FullName,
                        (int)stop.DangerousGetHandle(), () => attached.TrySetResult()),
                    CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
                void Wake()
                {
                    if (WakeFd((int)stop.DangerousGetHandle(), 1) != 0)
                        throw new IOException("Native stop wake failed.");
                }
                using var onLogout = login.Token.Register(Wake);
                try
                {
                    await Task.WhenAny(attached.Task, result).WaitAsync(TimeSpan.FromSeconds(12));
                    if (!attached.Task.IsCompleted) throw new IOException($"Native attach failed: {await result}");
                    string file = Path.Combine(mount.FullName, "fixture.bin");
                    Assert.Equal(["fixture.bin"], Directory.EnumerateFiles(mount.FullName).Select(Path.GetFileName));
                    byte[] actual = await File.ReadAllBytesAsync(file).WaitAsync(TimeSpan.FromSeconds(10));
                    Assert.Equal(expected, actual);
                    var refusal = Record.Exception(() => { using var _ = File.OpenWrite(file); });
                    Assert.True(refusal is IOException or UnauthorizedAccessException);
                    Console.WriteLine($"V8_MANAGED_FACTORY_SHA {cycle} {actual.Length} {Convert.ToHexString(SHA256.HashData(actual))}");
                }
                finally
                {
                    if (!result.IsCompleted)
                    {
                        if (cycle == 0) Wake(); else login.Cancel();
                    }
                    Assert.Equal(0, await result.WaitAsync(TimeSpan.FromSeconds(12)));
                    Assert.Equal(32, await ExecAsync("mountpoint", "-q", mount.FullName));
                    Console.WriteLine($"V8_MANAGED_FACTORY_CLEAN {cycle}");
                }
            }
        }
        finally
        {
            if (await ExecAsync("mountpoint", "-q", mount.FullName) == 32) root.Delete(recursive: true);
        }
    }

    [DllImport("libc", EntryPoint = "eventfd")]
    private static extern int EventFd(uint initial, int flags);

    [DllImport("libc", EntryPoint = "eventfd_write")]
    private static extern int WakeFd(int fd, ulong value);

    [KernelFuseFact]
    [Trait("Category", "RequiresKernelFuse")]
    public async Task V8WriteCoordinatorThroughKernelCreateCommitReplayOverwriteAndRemount()
    {
        Assert.True(OperatingSystem.IsLinux() && File.Exists("/dev/fuse"));
        // The broker intentionally simulates publication in RAM; this test exercises
        // the real FUSE kernel callbacks and V8 coordinator, not the HTTPS server.
        using var broker = new PublicationBroker();
        var state = Directory.CreateTempSubdirectory("cistanas-v8-kernel-");
        var mount = state.CreateSubdirectory("mount");
        string path = Path.Combine(mount.FullName, "fixture.bin");
        byte[] expected = Enumerable.Range(0, 4097).Select(i => (byte)(i % 251)).ToArray();
        try
        {
            await RunMountAsync(async adapter =>
            {
                using (var handle = File.OpenHandle(path, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    await RandomAccess.WriteAsync(handle, expected.AsMemory(2048), 2048);
                    await RandomAccess.WriteAsync(handle, expected.AsMemory(0, 2048), 0);
                    Assert.Empty(broker.Attempts);
                    Assert.Equal(-1, NativeFsync(handle));
                    Assert.Equal(5, Marshal.GetLastPInvokeError());
                    Assert.Equal(expected, broker.Image);
                    Assert.Equal(0, NativeFsync(handle));
                    Assert.Equal(0, NativeFsync(handle));
                }
                var first = Assert.Single(broker.Prepared);
                Assert.Equal(0L, first.Generation);
                Assert.Equal(new[] { first.Id, first.Id }, broker.Attempts);

                // Linux can defer FUSE RELEASE after close(2). Our scoped test backend
                // deliberately admits one handle; wait for the actual release callback.
                await WaitForReleaseAsync(adapter);
                using (var handle = File.OpenHandle(path, FileMode.Open, FileAccess.Write, FileShare.None))
                {
                    RandomAccess.SetLength(handle, expected.Length - 1);
                    byte[] patch = [71, 83, 97];
                    await RandomAccess.WriteAsync(handle, patch, 2031);
                    patch.CopyTo(expected, 2031);
                    Array.Resize(ref expected, expected.Length - 1);
                    Assert.Equal(0, NativeFsync(handle));
                }
                Assert.Equal(expected, broker.Image);
                Assert.Equal(2, broker.Prepared.Count);
                Assert.Equal(1L, broker.Prepared[1].Generation);
                Assert.Equal(3, broker.Attempts.Count);
                await WaitForReleaseAsync(adapter);
            });

            await RunMountAsync(async adapter =>
            {
                byte[] fresh = await File.ReadAllBytesAsync(path);
                Assert.Equal(expected, fresh);
                byte[] digest = SHA256.HashData(fresh);
                Assert.Equal(SHA256.HashData(expected), digest);
                Assert.Equal(3, broker.Attempts.Count);
                Console.WriteLine($"Real kernel V8 coordinator remount: {fresh.Length} bytes SHA-256 {Convert.ToHexString(digest)}; synthetic in-memory publication.");
            });
        }
        finally
        {
            if (await ExecAsync("mountpoint", "-q", mount.FullName) == 32)
                state.Delete(recursive: true);
        }

        async Task RunMountAsync(Func<V8FuseFixtureBackend, Task> test)
        {
            await using var adapter = new V8FuseFixtureBackend(mount.FullName, broker.Snapshot, broker.OpenAsync);
            Task loop = Task.Factory.StartNew(() => LinuxE2eeFuseMountHost.RunWritableForeground(adapter),
                CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            try
            {
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
                while (await ExecAsync("mountpoint", "-q", mount.FullName) != 0)
                {
                    if (loop.IsCompleted)
                    {
                        await loop;
                        throw new IOException("Linux FUSE exited before the fixture mount.");
                    }
                    await Task.Delay(50, timeout.Token);
                }
                await test(adapter).WaitAsync(TimeSpan.FromSeconds(15));
            }
            finally
            {
                if (!loop.IsCompleted)
                {
                    Assert.Equal(0, await ExecAsync("fusermount3", "-u", mount.FullName));
                    await loop.WaitAsync(TimeSpan.FromSeconds(10));
                }
            }
        }

    }

    private static async Task WaitForReleaseAsync(V8FuseFixtureBackend adapter)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        while (adapter.HasActiveHandle) await Task.Delay(10, timeout.Token);
    }

    [DllImport("libc", EntryPoint = "fsync", SetLastError = true)]
    private static extern int NativeFsync(SafeFileHandle fd);

    private static async Task<int> ExecAsync(string name, params string[] args)
    {
        var info = new ProcessStartInfo(name) { UseShellExecute = false };
        foreach (string arg in args) info.ArgumentList.Add(arg);
        using Process process = Process.Start(info) ?? throw new IOException($"Could not start {name}.");
        await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
        return process.ExitCode;
    }

    private sealed class PublicationBroker : IDisposable
    {
        private readonly object _gate = new();
        private readonly CancellationTokenSource _login = new();
        private long _generation;
        private Guid _last;
        private byte[] _image = [];
        internal byte[] Image { get { lock (_gate) return _image.ToArray(); } }
        internal List<(Guid Id, long Generation)> Prepared { get; } = [];
        internal List<Guid> Attempts { get; } = [];

        internal (long Generation, long Length)? Snapshot()
        {
            lock (_gate) return _generation == 0 ? null : (_generation, _image.LongLength);
        }

        internal Task<V8FuseWriteCoordinator> OpenAsync(long generation, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            lock (_gate)
            {
                Assert.Equal(_generation, generation);
                return Task.FromResult(new V8FuseWriteCoordinator(8192, _image, generation, _login.Token, Freeze));
            }
        }

        public void Dispose() => _login.Dispose();

        private Task<Func<CancellationToken, Task<long>>> Freeze(ReadOnlyMemory<byte> image, long expected, Guid saveId,
            CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            lock (_gate) Prepared.Add((saveId, expected));
            byte[] frozen = image.ToArray();
            return Task.FromResult<Func<CancellationToken, Task<long>>>(token =>
            {
                token.ThrowIfCancellationRequested();
                lock (_gate)
                {
                    Attempts.Add(saveId);
                    if (_last == saveId)
                    {
                        Assert.Equal(frozen, _image);
                        return Task.FromResult(_generation);
                    }
                    Assert.Equal(expected, _generation);
                    _image = frozen;
                    _last = saveId;
                    _generation++;
                    if (_generation == 1) throw new IOException("Synthetic success response lost.");
                    return Task.FromResult(_generation);
                }
            });
        }
    }
}
