using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using CistaNAS.Client.Api;
using CistaNAS.FileSystem.Fuse;
using CistaNAS.Shared.Crypto.V8;
using Microsoft.Win32.SafeHandles;
using Xunit;

namespace CistaNAS.Tests;

public sealed partial class V8NamedSequentialOwnerReopenHttpsTests
{
    private static async Task NativeSequentialWriteAsync(CistaNasV8SigningIdentityClient client, V8OwnerVolumesSession owner,
        V8OwnOwnerVolume volume, V8ContactIdentityCard card, string name, V8PinnedReadScope next, Guid committedOperation,
        byte[] volumePassword, byte[] communication, byte[] groupKey, long length, LoseNamedFinalize wire, CancellationToken login,
        bool checkAbandoned = true, long previousLength = 4133)
    {
        await WithNativeMountAsync(client, owner, volume, card, name, volumePassword, login,
            async (projection, mount, path) =>
            {
                var backend = new KnownLengthFixtureBackend(projection, name, next,
                    (index, input, size, ct) => client.ReplacePrivateSequentialOwnerFileAsync(owner, next,
                        checkAbandoned && index == 1 ? Guid.NewGuid() : committedOperation, size, input, groupKey, communication, login, ct), login);
                await RunKernelAsync(mount, () => LinuxE2eeFuseMountHost.RunKnownLengthFixtureForeground(backend), async () =>
                {
                    byte[] part = new byte[64 * 1024];
                    try
                    {
                        if (checkAbandoned)
                        {
                            using (var abandoned = File.OpenHandle(path, FileMode.Open, FileAccess.Write, FileShare.None))
                            {
                                Assert.Equal(0, NativeSequentialFtruncate(abandoned, length));
                                RandomAccess.Write(abandoned, part, 0);
                            } // libfuse Flush/Release must not initiate a commit.
                            await WaitNoHandlesAsync(() => backend.HasActiveWrite);
                        }
                        Assert.Equal(0, wire.FinalSuccesses);
                        using (var old = File.OpenRead(path))
                        using (var oldGenerated = new GeneratedBytes(previousLength))
                        {
                            Assert.Equal(previousLength, old.Length);
                            Assert.Equal(SHA256.HashData(oldGenerated), SHA256.HashData(old));
                        }
                        await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                        using (var handle = File.OpenHandle(path, FileMode.Open, FileAccess.Write, FileShare.None))
                        using (var input = new GeneratedBytes(length))
                        {
                            Assert.Equal(0, NativeSequentialFtruncate(handle, length));
                            for (long at = 0; at < length;)
                            {
                                int count = (int)Math.Min(part.Length, length - at);
                                input.ReadExactly(part.AsSpan(0, count));
                                RandomAccess.Write(handle, part.AsSpan(0, count), at);
                                at += count;
                            }
                            // Even a complete body does not publish until explicit fsync.
                            Assert.Equal(0, wire.FinalSuccesses);
                            Assert.Equal(0, NativeSequentialFsync(handle));
                        }
                        await WaitNoHandlesAsync(() => backend.HasActiveWrite);
                        Assert.Equal(checkAbandoned ? 2 : 1, backend.TotalWriteOpens);
                        Console.WriteLine($"V8_SEQ_NATIVE_O_WRONLY_FTRUNCATE_WRITE_FSYNC G{next.ContentGeneration}");
                    }
                    finally { CryptographicOperations.ZeroMemory(part); }
                });
            });
    }

    private static Task NativeSequentialReadbackAsync(CistaNasV8SigningIdentityClient client, V8OwnerVolumesSession owner,
        V8OwnOwnerVolume volume, V8ContactIdentityCard card, string name, byte[] volumePassword, long expectedLength,
        CancellationToken login, bool readOnly = false)
        => WithNativeMountAsync(client, owner, volume, card, name, volumePassword, login, (projection, mount, path)
            => RunKernelAsync(mount, () => LinuxE2eeFuseMountHost.RunV8OwnerForeground(projection), async () =>
            {
                await using var reader = File.OpenRead(path);
                Assert.Equal(expectedLength, reader.Length);
                using var generated = new GeneratedBytes(expectedLength);
                byte[] sha = await SHA256.HashDataAsync(reader, login);
                Assert.Equal(SHA256.HashData(generated), sha);
                Console.WriteLine($"V8_SEQ_NATIVE_KERNEL_REMOUNT_FULL_SHA {Convert.ToHexString(sha)}");
                if (readOnly)
                {
                    Assert.True(projection.Options.ReadOnly);
                    Console.WriteLine($"V8_SEQ_NATIVE_INDEPENDENT_PAIR_RO_FULL_SHA {Convert.ToHexString(sha)}");
                }
            }), readOnly: readOnly);

    private static async Task WithNativeMountAsync(CistaNasV8SigningIdentityClient client, V8OwnerVolumesSession owner,
        V8OwnOwnerVolume volume, V8ContactIdentityCard card, string name, byte[] volumePassword, CancellationToken login,
        Func<V8FuseNamedProjection, string, string, Task> run, bool readOnly = false)
    {
        Assert.True(OperatingSystem.IsLinux() && File.Exists("/dev/fuse"));
        string runnerTemp = Environment.GetEnvironmentVariable("RUNNER_TEMP") ?? throw new InvalidOperationException();
        var state = Directory.CreateDirectory(Path.Combine(runnerTemp, "qa-v8-seq-fuse-" + Guid.NewGuid().ToString("N")));
        var mount = state.CreateSubdirectory("mount");
        mount.UnixFileMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
        try
        {
            await using var adapter = await V8FuseVerifiedOwnerMount.OpenAsync(mount.FullName, true, client, owner, volume,
                card, _ => ValueTask.FromResult(volumePassword.ToArray()),
                _ => throw new IOException("An ordinary legacy write was not expected on this isolated mount."), login, readOnly: readOnly);
            await run(adapter.Projection, mount.FullName, Path.Combine(mount.FullName, name));
        }
        finally
        {
            if (await MountToolAsync("mountpoint", "-q", mount.FullName) != 0) state.Delete(recursive: true);
        }
    }

    private static async Task RunKernelAsync(string mount, Action native, Func<Task> action)
    {
        var loop = Task.Factory.StartNew(native, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        try
        {
            for (int attempt = 0; await MountToolAsync("mountpoint", "-q", mount) != 0; attempt++)
            {
                if (loop.IsCompleted) { await loop; throw new IOException("Kernel FUSE stopped before mounting."); }
                if (attempt >= 100) throw new TimeoutException("Kernel FUSE failed to mount.");
                await Task.Delay(100);
            }
            await action();
        }
        finally
        {
            if (await MountToolAsync("mountpoint", "-q", mount) == 0)
                Assert.Equal(0, await MountToolAsync("fusermount3", "-u", mount));
            await loop.WaitAsync(TimeSpan.FromSeconds(20));
        }
    }

    private static async Task<int> MountToolAsync(string tool, params string[] arguments)
    {
        var spec = new ProcessStartInfo(tool) { UseShellExecute = false };
        foreach (string arg in arguments) spec.ArgumentList.Add(arg);
        using var command = Process.Start(spec) ?? throw new IOException("Failed to start the isolated FUSE helper.");
        await command.WaitForExitAsync();
        return command.ExitCode;
    }

    private static async Task WaitNoHandlesAsync(Func<bool> any)
    {
        for (int i = 0; any() && i < 100; i++) await Task.Delay(20);
        Assert.False(any());
    }

    [DllImport("libc", EntryPoint = "ftruncate", SetLastError = true)]
    private static extern int NativeSequentialFtruncate(SafeFileHandle handle, long length);

    [DllImport("libc", EntryPoint = "fsync", SetLastError = true)]
    private static extern int NativeSequentialFsync(SafeFileHandle handle);

    // The existing signed projection remains the sole path/read authority. This
    // opt-in synthetic wrapper gives only one exact existing name a write-only handle.
    private sealed class KnownLengthFixtureBackend(V8FuseNamedProjection projection, string name, V8PinnedReadScope target,
        Func<int, Stream, long, CancellationToken, Task<V8PinnedReadScope>> publish, CancellationToken login)
        : ILinuxFuseBackend, ILinuxFuseExactExistingAccess
    {
        private const ulong Writer = ulong.MaxValue;
        private volatile V8FuseKnownLengthWriteSession? _write;
        private int _opens;
        internal int TotalWriteOpens => Volatile.Read(ref _opens);
        internal bool HasActiveWrite => _write is not null;
        public E2eeFuseMountOptions Options => projection.Options;
        public Task<E2eeFuseStat> GetAttrAsync(string path, CancellationToken ct = default) => projection.GetAttrAsync(path, ct);
        public E2eeFuseStat GetOpenFileAttr(ulong handle)
        {
            if (handle != Writer) return projection.GetOpenFileAttr(handle);
            var current = projection.GetAttrAsync(name).GetAwaiter().GetResult();
            return WriterSession().DeclaredLength < 0 ? current : current with { Length = WriterSession().DeclaredLength };
        }
        public Task<IReadOnlyList<E2eeFuseDirectoryEntry>> ReadDirAsync(string path, CancellationToken ct = default)
            => projection.ReadDirAsync(path, ct);
        public Task<ulong> OpenAsync(string path, bool write, bool create, bool truncate,
            CancellationToken ct = default, bool exclusive = false)
            => write || create || truncate ? throw new NotSupportedException("Fixture path-truncation and general writes are disabled.")
                : projection.OpenAsync(path, false, false, false, ct, exclusive);

        public async Task<ulong> OpenExistingAsync(string path, bool write, bool writeOnly, bool truncate,
            CancellationToken ct = default)
        {
            if (!write) return await OpenAsync(path, false, false, truncate, ct);
            if (!writeOnly || truncate || !string.Equals(path.Trim('/'), name, StringComparison.Ordinal))
                throw new NotSupportedException("Only the exact pre-sized, non-append O_WRONLY pathname is admitted.");
            var stat = await projection.GetAttrAsync(path, ct);
            if (stat.IsDirectory) throw new UnauthorizedAccessException();
            var pending = new V8FuseKnownLengthWriteSession(target,
                (body, length, stop) => publish(TotalWriteOpens, body, length, stop), login);
            if (Interlocked.CompareExchange(ref _write, pending, null) is not null)
            {
                await pending.DisposeAsync();
                throw new IOException("The isolated sequential write handle is already open.");
            }
            Interlocked.Increment(ref _opens);
            return Writer;
        }
        public Task<int> ReadAsync(ulong handle, Memory<byte> buffer, long offset, CancellationToken ct = default)
            => handle == Writer ? throw new UnauthorizedAccessException() : projection.ReadAsync(handle, buffer, offset, ct);
        public Task WriteAsync(ulong handle, ReadOnlyMemory<byte> buffer, long offset, CancellationToken ct = default)
            => handle == Writer ? WriterSession().WriteAsync(buffer, offset, ct) : throw new UnauthorizedAccessException();
        public Task FlushAsync(ulong handle, CancellationToken ct = default)
            => handle == Writer ? Task.CompletedTask : projection.FlushAsync(handle, ct);
        public async Task FsyncAsync(ulong handle, CancellationToken ct = default)
        {
            if (handle == Writer) await WriterSession().FsyncAsync(ct);
            else await projection.FsyncAsync(handle, ct);
        }
        public Task TruncateAsync(ulong handle, long length, CancellationToken ct = default)
            => handle == Writer ? WriterSession().DeclareLengthAsync(length, ct) : throw new UnauthorizedAccessException();
        public async Task ReleaseAsync(ulong handle)
        {
            if (handle != Writer) { await projection.ReleaseAsync(handle); return; }
            if (_write is { } pending)
            {
                await pending.DisposeAsync();
                Interlocked.CompareExchange(ref _write, null, pending);
            }
        }
        public Task MkdirAsync(string path, CancellationToken ct = default) => throw new NotSupportedException();
        public Task RmdirAsync(string path, CancellationToken ct = default) => throw new NotSupportedException();
        public Task UnlinkAsync(string path, CancellationToken ct = default) => throw new NotSupportedException();
        public Task RenameAsync(string sourcePath, string destinationPath, bool replace, CancellationToken ct = default)
            => throw new NotSupportedException();
        private V8FuseKnownLengthWriteSession WriterSession() => _write ?? throw new ObjectDisposedException(nameof(_write));
    }
}
