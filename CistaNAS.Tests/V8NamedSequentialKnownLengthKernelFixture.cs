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
        byte[] volumePassword, byte[] communication, long length, LoseNamedFinalize wire, CancellationToken login,
        bool checkAbandoned = true, long previousLength = 4133)
    {
        var discovered = Assert.IsType<V8PinnedReadScope>(
            await client.ReadPrivateNamedSequentialCapabilityAsync(owner, volume.Scope.VolumeId, login));
        Assert.Equal(next, discovered);
        Assert.Null(await client.ReadPrivateNamedSequentialCapabilityAsync(owner, Guid.NewGuid(), login));
        Console.WriteLine($"V8_SEQ_DISCOVERED_EXACT_MOUNT_TARGET G{discovered.ContentGeneration}");
        int opens = 0;
        Guid AllocateExact()
        {
            int index = Interlocked.Increment(ref opens);
            return checkAbandoned && index == 1 ? Guid.NewGuid() : committedOperation;
        }
        await WithNativeMountAsync(client, owner, volume, card, name, volumePassword, login,
            async (projection, mount, path) =>
            {
                await RunKernelAsync(mount, () => LinuxE2eeFuseMountHost.RunV8OwnerForeground(projection), async () =>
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
                            await WaitNoHandlesAsync(() => projection.HasActiveHandle);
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
                        await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                        Assert.Equal(checkAbandoned ? 2 : 1, Volatile.Read(ref opens));
                        Console.WriteLine($"V8_SEQ_NATIVE_O_WRONLY_FTRUNCATE_WRITE_FSYNC G{next.ContentGeneration}");
                        Console.WriteLine($"V8_SEQ_ACTUAL_OWNER_PROJECTION_WRITE G{next.ContentGeneration}");
                    }
                    finally { CryptographicOperations.ZeroMemory(part); }
                });
            }, knownLengthTarget: discovered, knownLengthCommunication: communication, allocateKnownLengthOperation: AllocateExact);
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
        Func<V8FuseNamedProjection, string, string, Task> run, bool readOnly = false,
        V8PinnedReadScope? knownLengthTarget = null, byte[]? knownLengthCommunication = null,
        Func<Guid>? allocateKnownLengthOperation = null)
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
                _ => knownLengthCommunication is null
                    ? throw new IOException("An ordinary legacy write was not expected on this isolated mount.")
                    : ValueTask.FromResult(knownLengthCommunication.ToArray()), login, readOnly: readOnly,
                knownLengthTarget: knownLengthTarget, allocateKnownLengthOperation: allocateKnownLengthOperation);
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

}
