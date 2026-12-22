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
    private static async Task VerifyActualKernelPinnedReadAsync(Uri origin, string ownerToken,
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
        string path = Path.Combine(mount.FullName, "pinned-read.bin");
        byte[] expected = Enumerable.Range(0, 2 * 1024 * 1024 + 37).Select(i => (byte)(i * 31 + 7)).ToArray();
        bool readOnlyPhase = false;
        using var writerTransport = handler();
        using var readerTransport = new ObserveReadRequests(handler());
        try
        {
            await MountAsync(writerTransport, async projection =>
            {
                using (var handle = File.OpenHandle(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
                {
                    for (int i = 0; i < expected.Length; i += 64 * 1024)
                        await RandomAccess.WriteAsync(handle, expected.AsMemory(i, Math.Min(64 * 1024, expected.Length - i)), i);
                    Assert.Equal(0, KernelPinnedReadFsync(handle));
                }
                await WaitForRelease(projection);
                Assert.True(File.Exists(path));
            });
            readOnlyPhase = true;
            await MountAsync(readerTransport, async projection =>
            {
                int peakRetainedBytes = 0;
                Assert.Empty(readerTransport.ChunkOrdinals);
                using (var handle = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    Assert.Equal(expected.Length, RandomAccess.GetLength(handle));
                    Assert.Empty(readerTransport.ChunkOrdinals);
                    Assert.Equal(0, readerTransport.SaveRequests);
                    byte[] tail = new byte[37];
                    Assert.Equal(tail.Length, await RandomAccess.ReadAsync(handle, tail, expected.Length - tail.Length));
                    Assert.Equal(expected[^tail.Length..], tail);
                    Assert.NotEmpty(readerTransport.ChunkOrdinals);
                    Assert.All(readerTransport.ChunkOrdinals, ordinal => Assert.Equal(2, ordinal));
                    byte[] head = new byte[17];
                    Assert.Equal(head.Length, await RandomAccess.ReadAsync(handle, head, 0));
                    Assert.Equal(expected[..head.Length], head);
                    Assert.Contains(0, readerTransport.ChunkOrdinals);
                    peakRetainedBytes = projection.RetainedAuthenticatedCacheBytes;
                    Assert.InRange(peakRetainedBytes, 1, 1024 * 1024);
                    int beforeHit = readerTransport.ChunkOrdinals.Count;
                    Assert.Equal(head.Length, await RandomAccess.ReadAsync(handle, head, 0));
                    Assert.Equal(beforeHit, readerTransport.ChunkOrdinals.Count);
                    await Task.Delay(TimeSpan.FromMilliseconds(2150));
                    Assert.Equal(0, projection.RetainedAuthenticatedCacheBytes);
                    Assert.Equal(head.Length, await RandomAccess.ReadAsync(handle, head, 0));
                    Assert.Equal(beforeHit + 1, readerTransport.ChunkOrdinals.Count);
                    Console.WriteLine($"QA_PINNED_READ_BOUNDED_RAM_TTL retainedChunkBytes={peakRetainedBytes}");
                    Console.WriteLine("QA_PINNED_READ_NO_BODY_ON_OPEN_AND_TAIL_ONLY_ON_SEEK");
                }
                await WaitForRelease(projection);
                Assert.Equal(0, readerTransport.SaveRequests);
                Assert.Equal(0, projection.RetainedAuthenticatedCacheBytes);
                await using var all = File.OpenRead(path);
                byte[] fullSha = await SHA256.HashDataAsync(all);
                Assert.Equal(SHA256.HashData(expected), fullSha);
                Console.WriteLine($"QA_PINNED_READ_NATIVE_REMOUNT_2097189_SHA {Convert.ToHexString(fullSha)}");
            });
            Assert.Equal(0, readerTransport.SaveRequests);
            Assert.InRange(readerTransport.ChunkOrdinals.Count, 6, 10);
            Console.WriteLine($"QA_PINNED_READ_NO_SAVE_ON_CLOSE chunks={readerTransport.ChunkOrdinals.Count}");
        }
        finally
        {
            if (await PinnedReadToolAsync("mountpoint", "-q", mount.FullName) != 0)
                state.Delete(recursive: true);
        }

        async Task MountAsync(HttpMessageHandler transport, Func<V8FuseNamedProjection, Task> body)
        {
            using var mounted = new CistaNasV8SigningIdentityClient(origin, ownerToken, transport);
            var owner = mounted.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await mounted.GetOwnAsync()),
                volume.Scope.DeploymentId, pin);
            await using var adapter = await V8FuseVerifiedOwnerMount.OpenAsync(mount.FullName, true, mounted, owner,
                volume, card, BorrowVolume, _ => readOnlyPhase
                    ? throw new IOException("A read-only handle must never request a save signature.")
                    : ValueTask.FromResult(signPassword.ToArray()), lifetime, allowRootCreate: !readOnlyPhase);
            var runner = Task.Factory.StartNew(() => LinuxE2eeFuseMountHost.RunWritableForeground(adapter.Projection),
                CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            try
            {
                for (int i = 0; await PinnedReadToolAsync("mountpoint", "-q", mount.FullName) != 0; i++)
                {
                    if (runner.IsCompleted) { await runner; throw new IOException("FUSE exited before mounting."); }
                    if (i >= 100) throw new TimeoutException("FUSE did not mount.");
                    await Task.Delay(100);
                }
                Console.WriteLine("QA_PINNED_READ_ACTUAL_KERNEL_MOUNT");
                await body(adapter.Projection);
            }
            finally
            {
                if (await PinnedReadToolAsync("mountpoint", "-q", mount.FullName) == 0)
                    Assert.Equal(0, await PinnedReadToolAsync("fusermount3", "-u", mount.FullName));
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

    private static async Task<int> PinnedReadToolAsync(string path, params string[] args)
    {
        var info = new ProcessStartInfo(path) { UseShellExecute = false };
        foreach (var arg in args) info.ArgumentList.Add(arg);
        using var process = Process.Start(info) ?? throw new IOException("Could not start the kernel mount helper.");
        await process.WaitForExitAsync();
        return process.ExitCode;
    }

    [DllImport("libc", EntryPoint = "fsync", SetLastError = true)]
    private static extern int KernelPinnedReadFsync(SafeFileHandle handle);

    private sealed class ObserveReadRequests(HttpMessageHandler handler) : DelegatingHandler(handler)
    {
        private readonly System.Collections.Concurrent.ConcurrentQueue<int> _chunks = new();
        private int _saves;
        internal IReadOnlyList<int> ChunkOrdinals => _chunks.ToArray();
        internal int SaveRequests => Volatile.Read(ref _saves);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            string path = request.RequestUri!.AbsolutePath;
            if (request.Method == HttpMethod.Get && path.Contains("/chunks/", StringComparison.Ordinal)
                && int.TryParse(path[(path.LastIndexOf('/') + 1)..], out int ordinal))
                _chunks.Enqueue(ordinal);
            if (request.Method is { } method && method != HttpMethod.Get && method != HttpMethod.Head
                && path.Contains("-saves/", StringComparison.Ordinal))
                Interlocked.Increment(ref _saves);
            return base.SendAsync(request, ct);
        }
    }
}
