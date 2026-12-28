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
        long previousLength = 4133)
    {
        var discovered = Assert.IsType<V8PinnedReadScope>(
            await client.ReadPrivateNamedSequentialCapabilityAsync(owner, volume.Scope.VolumeId, login));
        Assert.Equal(next, discovered);
        Assert.Null(await client.ReadPrivateNamedSequentialCapabilityAsync(owner, Guid.NewGuid(), login));
        Console.WriteLine($"V8_SEQ_DISCOVERED_EXACT_MOUNT_TARGET G{discovered.ContentGeneration}");
        int opens = 0;
        Guid AllocateExact()
        {
            Interlocked.Increment(ref opens);
            return committedOperation;
        }
        await WithNativeMountAsync(client, owner, volume, card, name, volumePassword, login,
            async (projection, mount, path) =>
            {
                await RunKernelAsync(mount, () => LinuxE2eeFuseMountHost.RunV8OwnerForeground(projection), async () =>
                {
                    byte[] part = new byte[64 * 1024];
                    try
                    {
                        // Abandonment with an acknowledged begin has a separate
                        // deterministic fixture; a clean paired restore must
                        // not mix an intentionally retained incomplete admission.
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
                        Assert.Equal(1, Volatile.Read(ref opens));
                        Console.WriteLine($"V8_SEQ_NATIVE_O_WRONLY_FTRUNCATE_WRITE_FSYNC G{next.ContentGeneration}");
                        Console.WriteLine($"V8_SEQ_ACTUAL_OWNER_PROJECTION_WRITE G{next.ContentGeneration}");
                    }
                    finally { CryptographicOperations.ZeroMemory(part); }
                });
            }, knownLengthTarget: discovered, knownLengthCommunication: communication, allocateKnownLengthOperation: AllocateExact);
    }

    private static async Task NativeRandomWriteAsync(CistaNasV8SigningIdentityClient client,
        V8OwnerVolumesSession owner, V8OwnOwnerVolume volume, V8ContactIdentityCard card, string name,
        V8PinnedReadScope next, Guid operation, byte[] volumePassword, byte[] communication,
        long previousLength, long length, LoseNamedFinalize wire, CancellationToken login)
    {
        var discovered = Assert.IsType<V8PinnedReadScope>(
            await client.ReadPrivateNamedSequentialCapabilityAsync(owner, volume.Scope.VolumeId, login));
        Assert.Equal(next, discovered);
        byte[] Pattern(long offset, int count) => Enumerable.Range(0, count)
            .Select(i => unchecked((byte)((offset + i) * 53 + 11))).ToArray();
        await WithNativeMountAsync(client, owner, volume, card, name, volumePassword, login,
            async (projection, mount, path) =>
            {
                await RunKernelAsync(mount, () => LinuxE2eeFuseMountHost.RunV8OwnerForeground(projection), async () =>
                {
                    Console.WriteLine("V8_NATIVE_RANDOM_STAGE OPEN_RDWR");
                    using (var handle = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                    {
                        Console.WriteLine("V8_NATIVE_RANDOM_STAGE BASELINE_LENGTH");
                        Assert.Equal(previousLength, RandomAccess.GetLength(handle));
                        // Clean fsync never begins a replacement.
                        Console.WriteLine("V8_NATIVE_RANDOM_STAGE CLEAN_FSYNC");
                        Assert.Equal(0, NativeSequentialFsync(handle));
                        Assert.Equal(0, wire.FinalSuccesses);
                        const long cross = 1024 * 1024 - 2, later = 3 * 1024 * 1024 + 7;
                        byte[] patch = [0xff, 0xee, 0xdd, 0xcc];
                        byte[] observed = new byte[4];
                        // Two disjoint writes, a chunk-crossing write and an out-of-order correction.
                        Console.WriteLine("V8_NATIVE_RANDOM_STAGE CROSS_AND_DISJOINT_WRITE");
                        RandomAccess.Write(handle, patch, later);
                        RandomAccess.Write(handle, patch, cross);
                        Assert.Equal(4, RandomAccess.Read(handle, observed, cross));
                        Assert.Equal(patch, observed);
                        Assert.Equal(4, RandomAccess.Read(handle, observed, later));
                        Assert.Equal(patch, observed);
                        RandomAccess.Write(handle, Pattern(cross, 4), cross);
                        RandomAccess.Write(handle, Pattern(later, 4), later);
                        Console.WriteLine("V8_NATIVE_RANDOM_STAGE SHRINK_EXTEND_ZERO");
                        long retained = previousLength - 10;
                        Assert.Equal(0, NativeSequentialFtruncate(handle, retained));
                        Assert.Equal(retained, (await projection.GetAttrAsync(name, login)).Length);
                        Assert.Equal(retained, RandomAccess.GetLength(handle));
                        Assert.Equal(retained, new FileInfo(path).Length);
                        Assert.Equal(0, NativeSequentialFtruncate(handle, length));
                        Assert.Equal(length, (await projection.GetAttrAsync(name, login)).Length);
                        Assert.Equal(length, RandomAccess.GetLength(handle));
                        Assert.Equal(length, new FileInfo(path).Length);
                        byte[] hole = new byte[checked((int)(length - retained))];
                        Assert.Equal(hole.Length, RandomAccess.Read(handle, hole, retained));
                        Assert.All(hole, x => Assert.Equal(0, x));
                        // Extension bytes are written tail first: a streaming
                        // O_WRONLY writer would reject these offsets.
                        Console.WriteLine("V8_NATIVE_RANDOM_STAGE REVERSE_ORDER_EXTENSION");
                        RandomAccess.Write(handle, Pattern(length - 4, 4), length - 4);
                        RandomAccess.Write(handle, Pattern(retained, hole.Length - 4), retained);
                        Assert.Equal(0, wire.FinalSuccesses);
                        Console.WriteLine("V8_NATIVE_RANDOM_STAGE DIRTY_FSYNC");
                        Assert.Equal(0, NativeSequentialFsync(handle));
                    }
                    Console.WriteLine("V8_NATIVE_RANDOM_STAGE RELEASE_REOPEN");
                    await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                    using var reopened = File.OpenRead(path);
                    Assert.Equal(length, reopened.Length);
                    using var generated = new GeneratedBytes(length);
                    Assert.Equal(SHA256.HashData(generated), SHA256.HashData(reopened));
                    Console.WriteLine($"V8_NATIVE_BOUNDED_RANDOM_RDWR_CROSS_CHUNK_TRUNCATE_ZERO_EXTEND_FSYNC_FULL_SHA G{next.ContentGeneration}");
                    Console.WriteLine($"V8_SEQ_ACTUAL_OWNER_PROJECTION_WRITE G{next.ContentGeneration}");
                });
            }, knownLengthTarget: discovered, knownLengthCommunication: communication,
            allocateKnownLengthOperation: () => operation, allowBoundedRandomReplacement: true);
    }

    private static async Task ManagedRandomWriteAsync(CistaNasV8SigningIdentityClient client,
        V8OwnerVolumesSession owner, V8OwnOwnerVolume volume, V8ContactIdentityCard card, string name,
        V8PinnedReadScope next, Guid operation, byte[] volumePassword, byte[] communication,
        long previousLength, long length, LoseNamedFinalize wire, CancellationToken login)
    {
        var discovered = Assert.IsType<V8PinnedReadScope>(
            await client.ReadPrivateNamedSequentialCapabilityAsync(owner, volume.Scope.VolumeId, login));
        Assert.Equal(next, discovered);
        byte[] Pattern(long offset, int count) => Enumerable.Range(0, count)
            .Select(i => unchecked((byte)((offset + i) * 53 + 11))).ToArray();
        await WithNativeMountAsync(client, owner, volume, card, name, volumePassword, login,
            async (projection, _, _) =>
            {
                ulong handle = await projection.OpenExistingAsync(name, true, false, false, login);
                try
                {
                    Assert.Equal(previousLength, projection.GetOpenFileAttr(handle).Length);
                    await projection.FsyncAsync(handle, login);
                    Assert.Equal(0, wire.FinalSuccesses);
                    const long cross = 1024 * 1024 - 2, later = 3 * 1024 * 1024 + 7;
                    byte[] patch = [0xff, 0xee, 0xdd, 0xcc], observed = new byte[4];
                    await projection.WriteAsync(handle, patch, later, login);
                    await projection.WriteAsync(handle, patch, cross, login);
                    Assert.Equal(4, await projection.ReadAsync(handle, observed, cross, login));
                    Assert.Equal(patch, observed);
                    await projection.WriteAsync(handle, Pattern(cross, 4), cross, login);
                    await projection.WriteAsync(handle, Pattern(later, 4), later, login);
                    long retained = previousLength - 10;
                    await projection.TruncateAsync(handle, retained, login);
                    Assert.Equal(retained, projection.GetOpenFileAttr(handle).Length);
                    Assert.Equal(retained, (await projection.GetAttrAsync(name, login)).Length);
                    Assert.Equal(retained, Assert.Single(await projection.ReadDirAsync("/", login)).Length);
                    await projection.TruncateAsync(handle, length, login);
                    Assert.Equal(length, projection.GetOpenFileAttr(handle).Length);
                    Assert.Equal(length, (await projection.GetAttrAsync(name, login)).Length);
                    Assert.Equal(length, Assert.Single(await projection.ReadDirAsync("/", login)).Length);
                    byte[] hole = new byte[checked((int)(length - retained))];
                    Assert.Equal(hole.Length, await projection.ReadAsync(handle, hole, retained, login));
                    Assert.All(hole, b => Assert.Equal(0, b));
                    await projection.WriteAsync(handle, Pattern(length - 4, 4), length - 4, login);
                    await projection.WriteAsync(handle, Pattern(retained, hole.Length - 4), retained, login);
                    await projection.FlushAsync(handle, login);
                    Assert.Equal(0, wire.FinalSuccesses);
                    await projection.FsyncAsync(handle, login);
                }
                finally { await projection.ReleaseAsync(handle); }
                ulong reopened = await projection.OpenAsync(name, false, false, false, login);
                try
                {
                    using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                    byte[] bytes = new byte[64 * 1024];
                    for (long offset = 0; offset < length;)
                    {
                        int n = await projection.ReadAsync(reopened, bytes, offset, login);
                        Assert.True(n > 0);
                        hash.AppendData(bytes.AsSpan(0, n));
                        offset += n;
                    }
                    using var generated = new GeneratedBytes(length);
                    Assert.Equal(SHA256.HashData(generated), hash.GetHashAndReset());
                }
                finally { await projection.ReleaseAsync(reopened); }
                Console.WriteLine($"V8_MANAGED_BOUNDED_RANDOM_SIGNED_HTTPS_FSYNCDATA_FULL_SHA G{next.ContentGeneration}");
            }, knownLengthTarget: discovered, knownLengthCommunication: communication,
            allocateKnownLengthOperation: () => operation, allowBoundedRandomReplacement: true, requireKernel: false);
    }

    private static async Task DifferentialRandomWriteAsync(CistaNasV8SigningIdentityClient client,
        V8OwnerVolumesSession owner, V8OwnOwnerVolume volume, V8ContactIdentityCard card, string name,
        V8PinnedReadScope next, Guid operation, byte[] volumePassword, byte[] communication,
        long previousLength, long length, LoseNamedFinalize wire, CancellationToken login, bool native)
    {
        var discovered = Assert.IsType<V8PinnedReadScope>(
            await client.ReadPrivateDifferentialCapabilityAsync(owner, volume.Scope.VolumeId, login));
        Assert.Equal(next, discovered);
        Assert.Null(await client.ReadPrivateDifferentialCapabilityAsync(owner, Guid.NewGuid(), login));
        int stageBefore = wire.DeltaStages, finalsBefore = wire.DeltaFinalSuccesses;
        int draftStageLossBefore = wire.DraftStageDropped, draftFinalLossBefore = wire.DraftFinalDropped;
        int opens = 0;
        Guid Allocate() => Interlocked.Increment(ref opens) == 1 ? operation : Guid.NewGuid();
        byte[] Pattern(long at, int count) => Enumerable.Range(0, count)
            .Select(i => unchecked((byte)((at + i) * 53 + 11))).ToArray();

        await WithNativeMountAsync(client, owner, volume, card, name, volumePassword, login,
            async (projection, mount, path) =>
            {
                if (native)
                {
                    await RunKernelAsync(mount, () => LinuxE2eeFuseMountHost.RunV8OwnerForeground(projection), async () =>
                    {
                        using (var handle = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                        {
                            Assert.Equal(previousLength, RandomAccess.GetLength(handle));
                            Assert.Equal(0, NativeSequentialFsync(handle));
                            Assert.Equal(stageBefore, wire.DeltaStages);
                            Assert.Equal(0, NativeSequentialFtruncate(handle, length));
                            Assert.Equal(length, RandomAccess.GetLength(handle));
                            byte[] zero = new byte[64];
                            Assert.Equal(zero.Length, RandomAccess.Read(handle, zero, previousLength));
                            Assert.All(zero, x => Assert.Equal(0, x));
                            byte[] patch = [0x21, 0x43, 0x65, 0x87];
                            RandomAccess.Write(handle, patch, 5);
                            byte[] check = new byte[4];
                            Assert.Equal(4, RandomAccess.Read(handle, check, 5));
                            Assert.Equal(patch, check);
                            RandomAccess.Write(handle, Pattern(5, 4), 5);
                            // Out-of-order write across the newly introduced 1MiB
                            // boundary, then fill the entire zero-extended suffix.
                            long cross = previousLength + 1024 * 1024 - 2;
                            RandomAccess.Write(handle, Pattern(cross, 4), cross);
                            for (long at = previousLength; at < length;)
                            {
                                int take = (int)Math.Min(64 * 1024, length - at);
                                RandomAccess.Write(handle, Pattern(at, take), at);
                                at += take;
                            }
                            Assert.Equal(finalsBefore, wire.DeltaFinalSuccesses);
                            Assert.Equal(0, NativeSequentialFsync(handle));
                        }
                        await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                        using (var reopened = File.OpenRead(path))
                        using (var generated = new GeneratedBytes(length))
                        {
                            Assert.Equal(length, reopened.Length);
                            Assert.Equal(SHA256.HashData(generated), SHA256.HashData(reopened));
                        }
                        await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                        using (var nextHandle = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                        {
                            Assert.Equal(length, RandomAccess.GetLength(nextHandle));
                            Assert.Equal(0, NativeSequentialFsync(nextHandle));
                        }
                        await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                        Assert.Equal(2, opens);
                        Console.WriteLine($"V8_NATIVE_DIFFERENTIAL_RDWR_GROW_CROSS_CHUNK_FSYNC_FULL_SHA G{next.ContentGeneration} BYTES={length} CHANGED=3 REOPEN_NEXT");
                    });
                }
                else
                {
                    ulong handle = await projection.OpenExistingAsync(name, true, false, false, login);
                    try
                    {
                        Assert.Equal(previousLength, projection.GetOpenFileAttr(handle).Length);
                        await projection.FsyncAsync(handle, login);
                        Assert.Equal(stageBefore, wire.DeltaStages);
                        await projection.TruncateAsync(handle, length, login);
                        byte[] zero = new byte[64];
                        Assert.Equal(zero.Length, await projection.ReadAsync(handle, zero, previousLength, login));
                        Assert.All(zero, x => Assert.Equal(0, x));
                        byte[] patch = [0x21, 0x43, 0x65, 0x87];
                        await projection.WriteAsync(handle, patch, 5, login);
                        byte[] check = new byte[4];
                        Assert.Equal(4, await projection.ReadAsync(handle, check, 5, login));
                        Assert.Equal(patch, check);
                        await projection.WriteAsync(handle, Pattern(5, 4), 5, login);
                        long cross = previousLength + 1024 * 1024 - 2;
                        await projection.WriteAsync(handle, Pattern(cross, 4), cross, login);
                        for (long at = previousLength; at < length;)
                        {
                            int take = (int)Math.Min(64 * 1024, length - at);
                            await projection.WriteAsync(handle, Pattern(at, take), at, login);
                            at += take;
                        }
                        Assert.Equal(finalsBefore, wire.DeltaFinalSuccesses);
                        await projection.FsyncAsync(handle, login);
                    }
                    finally { await projection.ReleaseAsync(handle); }
                    ulong nextHandle = await projection.OpenExistingAsync(name, true, false, false, login);
                    try { Assert.Equal(length, projection.GetOpenFileAttr(nextHandle).Length); await projection.FsyncAsync(nextHandle, login); }
                    finally { await projection.ReleaseAsync(nextHandle); }
                    Assert.Equal(2, opens);
                    Console.WriteLine($"V8_MANAGED_DIFFERENTIAL_RDWR_GROW_CROSS_CHUNK_FSYNC G{next.ContentGeneration} BYTES={length} CHANGED=3 REOPEN_NEXT");
                }
                Assert.Equal(stageBefore + 3 + wire.DraftStageDropped - draftStageLossBefore, wire.DeltaStages);
                Assert.Equal(finalsBefore + 1 + wire.DraftFinalDropped - draftFinalLossBefore, wire.DeltaFinalSuccesses);
            }, knownLengthTarget: discovered, knownLengthCommunication: communication,
            allocateKnownLengthOperation: Allocate, allowBoundedRandomReplacement: true,
            requireKernel: native, allowPrivateDifferentialReplacement: true);
    }

    private static async Task DifferentialAppendAsync(CistaNasV8SigningIdentityClient client,
        V8OwnerVolumesSession owner, V8OwnOwnerVolume volume, V8ContactIdentityCard card, string name,
        V8PinnedReadScope next, Guid operation, byte[] volumePassword, byte[] communication,
        long previousLength, long length, LoseNamedFinalize wire, CancellationToken login, bool native)
    {
        var discovered = Assert.IsType<V8PinnedReadScope>(
            await client.ReadPrivateDifferentialCapabilityAsync(owner, volume.Scope.VolumeId, login));
        Assert.Equal(next, discovered);
        int stages = wire.DeltaStages, finals = wire.DeltaFinalSuccesses, opens = 0;
        int draftStageLossBefore = wire.DraftStageDropped, draftFinalLossBefore = wire.DraftFinalDropped;
        long middle = previousLength + 1024 * 1024;
        Guid Allocate() => Interlocked.Increment(ref opens) == 1 ? Guid.NewGuid() : operation;
        byte[] Pattern(long at, int count) => Enumerable.Range(0, count)
            .Select(i => unchecked((byte)((at + i) * 53 + 11))).ToArray();
        await WithNativeMountAsync(client, owner, volume, card, name, volumePassword, login,
            async (projection, mount, path) =>
            {
                if (native)
                {
                    await RunKernelAsync(mount, () => LinuxE2eeFuseMountHost.RunV8OwnerForeground(projection), async () =>
                    {
                        // Linux O_WRONLY|O_APPEND. Explicitly pass a stale offset
                        // to exercise append semantics rather than an assumed EOF.
                        int fd = NativeAppendOpen(path, 1 | 0x400);
                        Assert.True(fd >= 0, $"open errno {Marshal.GetLastPInvokeError()}");
                        using (var handle = new SafeFileHandle((IntPtr)fd, ownsHandle: true))
                        {
                            Assert.Equal(previousLength, RandomAccess.GetLength(handle));
                            for (long at = previousLength; at < middle;)
                            {
                                int n = (int)Math.Min(64 * 1024, middle - at);
                                RandomAccess.Write(handle, Pattern(at, n), 0);
                                at += n;
                            }
                            Assert.Equal(middle, RandomAccess.GetLength(handle));
                            Assert.Equal(finals, wire.DeltaFinalSuccesses);
                            Assert.Equal(0, NativeSequentialFsync(handle));
                            Assert.Equal(stages + 1 + wire.DraftStageDropped - draftStageLossBefore, wire.DeltaStages);
                            Assert.Equal(0, NativeSequentialFsync(handle)); // clean, no new operation
                            RandomAccess.Write(handle, Pattern(middle, checked((int)(length - middle))), 0);
                            Assert.Equal(length, RandomAccess.GetLength(handle));
                            Assert.Equal(finals + 1 + wire.DraftFinalDropped - draftFinalLossBefore, wire.DeltaFinalSuccesses);
                            Assert.Equal(0, NativeSequentialFsync(handle));
                        }
                        await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                        using var reopened = File.OpenRead(path);
                        using var generated = new GeneratedBytes(length);
                        Assert.Equal(length, reopened.Length);
                        Assert.Equal(SHA256.HashData(generated), SHA256.HashData(reopened));
                        Console.WriteLine($"V8_NATIVE_DIFFERENTIAL_O_APPEND_TWO_FSYNC_FULL_SHA G{next.ContentGeneration + 1} BYTES={length} CHANGED=2 SAME_HANDLE");
                    });
                }
                else
                {
                    ulong handle = await projection.OpenExistingAsync(name, true, true, false, login, append: true);
                    try
                    {
                        for (long at = previousLength; at < middle;)
                        {
                            int n = (int)Math.Min(64 * 1024, middle - at);
                            await projection.WriteAsync(handle, Pattern(at, n), 0, login);
                            at += n;
                        }
                        Assert.Equal(middle, projection.GetOpenFileAttr(handle).Length);
                        Assert.Equal(finals, wire.DeltaFinalSuccesses);
                        await projection.FsyncAsync(handle, login);
                        Assert.Equal(stages + 1 + wire.DraftStageDropped - draftStageLossBefore, wire.DeltaStages);
                        await projection.FsyncAsync(handle, login);
                        await projection.WriteAsync(handle, Pattern(middle, checked((int)(length - middle))), 0, login);
                        Assert.Equal(length, projection.GetOpenFileAttr(handle).Length);
                        Assert.Equal(finals + 1 + wire.DraftFinalDropped - draftFinalLossBefore, wire.DeltaFinalSuccesses);
                        await projection.FsyncAsync(handle, login);
                    }
                    finally { await projection.ReleaseAsync(handle); }
                    Console.WriteLine($"V8_MANAGED_DIFFERENTIAL_O_APPEND_TWO_FSYNC G{next.ContentGeneration + 1} BYTES={length} CHANGED=2 SAME_HANDLE");
                }
                Assert.Equal(stages + 2 + wire.DraftStageDropped - draftStageLossBefore, wire.DeltaStages);
                Assert.Equal(finals + 2 + wire.DraftFinalDropped - draftFinalLossBefore, wire.DeltaFinalSuccesses);
                Assert.Equal(2, opens);
            }, knownLengthTarget: discovered, knownLengthCommunication: communication,
            allocateKnownLengthOperation: Allocate, allowBoundedRandomReplacement: true,
            requireKernel: native, allowPrivateDifferentialReplacement: true);
    }

    [DllImport("libc", EntryPoint = "open", SetLastError = true)]
    private static extern int NativeAppendOpen([MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags);

    private static readonly long LargeDeltaPatchOffset = 80L * 1024 * 1024 - 2;
    private static readonly byte[] LargeDeltaPatch = [0x81, 0x42, 0x63, 0x94];
    private const long OverlayRewriteOffset = 10L * 1024 * 1024 + 123;
    private static readonly byte[] OverlayRewrite = [0x39, 0x51, 0x73, 0x95];
    private static void ApplyOverlayFixturePattern(long start, Span<byte> bytes, bool expandedChanged = false)
    {
        for (int ordinal = 10; ordinal < (expandedChanged ? 30 : 16); ordinal++)
        {
            long pageStart = (long)ordinal * 1024 * 1024;
            long first = Math.Max(start, pageStart), last = Math.Min(start + bytes.Length, pageStart + 1024 * 1024);
            if (first < last) bytes.Slice((int)(first - start), (int)(last - first)).Fill((byte)(0xA0 + ordinal));
        }
        for (int i = 0; i < OverlayRewrite.Length; i++)
            if (OverlayRewriteOffset + i >= start && OverlayRewriteOffset + i < start + bytes.Length)
                bytes[(int)(OverlayRewriteOffset + i - start)] = OverlayRewrite[i];
    }


    // Actual large random edit across two existing high ordinals, truncate off a
    // whole tail ordinal, then append through O_APPEND to reintroduce it.
    private static async Task LargeDeltaRandomLifecycleAsync(CistaNasV8SigningIdentityClient client,
        V8OwnerVolumesSession owner, V8OwnOwnerVolume volume, V8ContactIdentityCard card, string name,
        V8PinnedReadScope target, byte[] volumePassword, byte[] communication, long initialLength,
        long finalLength, LoseNamedFinalize wire, CancellationToken login, bool native, bool overlay = false, Func<Task>? beforeFsync = null, bool expandedChanged = false)
    {
        var discovered = Assert.IsType<V8PrivateDifferentialWriteCapability>(
            await client.ReadPrivateDifferentialWriteCapabilityAsync(owner, volume.Scope.VolumeId, login));
        Assert.Equal(target, discovered.Target);
        Assert.Equal(100L * 1024 * 1024, discovered.MaxPlainLength);
        Assert.Equal(overlay ? 24 : 0, discovered.MaxOverlayCandidates);
        Assert.Equal(expandedChanged ? 24 : 16, discovered.MaxChangedChunks);
        long shortened = 96L * 1024 * 1024 - 17;
        byte[] suffix = Enumerable.Range(0, checked((int)(finalLength - shortened)))
            .Select(i => unchecked((byte)((shortened + i) * 53 + 11))).ToArray();
        await WithNativeMountAsync(client, owner, volume, card, name, volumePassword, login,
            async (projection, mount, path) =>
            {
                if (native)
                {
                    await RunKernelAsync(mount, () => LinuxE2eeFuseMountHost.RunV8OwnerForeground(projection), async () =>
                    {
                        using (var handle = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                        {
                            Assert.Equal(initialLength, RandomAccess.GetLength(handle));
                            if (overlay)
                            {
                                for (int ordinal = 10; ordinal < (expandedChanged ? 30 : 16); ordinal++)
                                {
                                    byte[] page = new byte[1024 * 1024];
                                    Array.Fill(page, (byte)(0xA0 + ordinal));
                                    RandomAccess.Write(handle, page, (long)ordinal * page.Length);
                                    Assert.InRange(projection.RetainedDirtyPageBytes, 0, 4 * 1024 * 1024);
                                }
                                byte[] old = new byte[4];
                                Assert.Equal(4, RandomAccess.Read(handle, old, OverlayRewriteOffset));
                                Assert.All(old, b => Assert.Equal((byte)0xAA, b));
                                RandomAccess.Write(handle, OverlayRewrite, OverlayRewriteOffset);
                            }
                            RandomAccess.Write(handle, LargeDeltaPatch, LargeDeltaPatchOffset);
                            byte[] patch = new byte[4];
                            Assert.Equal(4, RandomAccess.Read(handle, patch, LargeDeltaPatchOffset));
                            Assert.Equal(LargeDeltaPatch, patch);
                            Assert.Equal(0, NativeSequentialFtruncate(handle, shortened));
                            Assert.Equal(shortened, RandomAccess.GetLength(handle));
                            Assert.Equal(0, wire.DeltaFinalSuccesses);
                            Assert.InRange(projection.RetainedDirtyPageBytes, 0, 4 * 1024 * 1024);
                            if (beforeFsync is not null) await beforeFsync();
                            Assert.Equal(0, NativeSequentialFsync(handle));
                        }
                        await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                        using (var verify = File.OpenRead(path))
                        using (var expected = new GeneratedBytes(shortened, LargeDeltaPatchOffset, LargeDeltaPatch, overlay, expandedChanged))
                            Assert.Equal(SHA256.HashData(expected), SHA256.HashData(verify));
                        await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                        int fd = NativeAppendOpen(path, 1 | 0x400);
                        Assert.True(fd >= 0, $"open errno {Marshal.GetLastPInvokeError()}");
                        using (var handle = new SafeFileHandle((IntPtr)fd, ownsHandle: true))
                        {
                            Assert.Equal(shortened, RandomAccess.GetLength(handle));
                            RandomAccess.Write(handle, suffix, 0); // stale offset; O_APPEND selects EOF
                            Assert.Equal(finalLength, RandomAccess.GetLength(handle));
                            Assert.Equal(0, NativeSequentialFsync(handle));
                        }
                        await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                        using (var verify = File.OpenRead(path))
                        using (var expected = new GeneratedBytes(finalLength, LargeDeltaPatchOffset, LargeDeltaPatch, overlay, expandedChanged))
                            Assert.Equal(SHA256.HashData(expected), SHA256.HashData(verify));
                        Console.WriteLine($"V8_DELTA_LARGE_NATIVE_RANDOM_TRUNCATE_APPEND_FULL_SHA BYTES={finalLength} G4");
                        if (expandedChanged) Console.WriteLine("V8_DELTA_EXPANDED_NATIVE_TWENTY_MIB_DIRTY_CAP4_REWRITE_RESTORE");
                        else if (overlay) Console.WriteLine("V8_DELTA_OVERLAY_NATIVE_SIX_MIB_DIRTY_CAP4_REWRITE_RESTORE");
                    });
                }
                else
                {
                    ulong handle = await projection.OpenExistingAsync(name, true, false, false, login);
                    try
                    {
                        Assert.Equal(initialLength, projection.GetOpenFileAttr(handle).Length);
                        if (overlay)
                        {
                            for (int ordinal = 10; ordinal < (expandedChanged ? 30 : 16); ordinal++)
                            {
                                byte[] page = new byte[1024 * 1024];
                                Array.Fill(page, (byte)(0xA0 + ordinal));
                                await projection.WriteAsync(handle, page, (long)ordinal * page.Length, login);
                                Assert.InRange(projection.RetainedDirtyPageBytes, 0, 4 * 1024 * 1024);
                            }
                            byte[] old = new byte[4];
                            Assert.Equal(4, await projection.ReadAsync(handle, old, OverlayRewriteOffset, login));
                            Assert.All(old, b => Assert.Equal((byte)0xAA, b));
                            await projection.WriteAsync(handle, OverlayRewrite, OverlayRewriteOffset, login);
                        }
                        await projection.WriteAsync(handle, LargeDeltaPatch, LargeDeltaPatchOffset, login);
                        byte[] patch = new byte[4];
                        Assert.Equal(4, await projection.ReadAsync(handle, patch, LargeDeltaPatchOffset, login));
                        Assert.Equal(LargeDeltaPatch, patch);
                        await projection.TruncateAsync(handle, shortened, login);
                        Assert.Equal(shortened, projection.GetOpenFileAttr(handle).Length);
                        Assert.Equal(0, wire.DeltaFinalSuccesses);
                        Assert.InRange(projection.RetainedDirtyPageBytes, 0, 4 * 1024 * 1024);
                        if (beforeFsync is not null) await beforeFsync();
                        await projection.FsyncAsync(handle, login);
                    }
                    finally { await projection.ReleaseAsync(handle); }
                    handle = await projection.OpenExistingAsync(name, true, true, false, login, append: true);
                    try
                    {
                        await projection.WriteAsync(handle, suffix, 0, login);
                        Assert.Equal(finalLength, projection.GetOpenFileAttr(handle).Length);
                        await projection.FsyncAsync(handle, login);
                    }
                    finally { await projection.ReleaseAsync(handle); }
                    Console.WriteLine($"V8_DELTA_LARGE_MANAGED_RANDOM_TRUNCATE_APPEND BYTES={finalLength} G4");
                }
                Assert.Equal((overlay ? (expandedChanged ? 25 : 11) : 5) + wire.DraftStageDropped, wire.DeltaStages);
                if (overlay)
                {
                    Assert.True(wire.OverlayStages >= 4);
                    Assert.True(wire.OverlayReads >= 2);
                    Assert.Equal(1, wire.OverlayStageDropped);
                    Assert.True(wire.OverlayExactStageRetry);
                }
                Assert.Equal(2 + wire.DraftFinalDropped, wire.DeltaFinalSuccesses);
                Assert.True(wire.DraftExactStageRetry);
                Assert.All(wire.DraftCompactFinalBodies, b => Assert.InRange(b.Length, 1, 8 * 1024));
                Assert.Equal(wire.DraftCompactFinalBodies[0], wire.DraftCompactFinalBodies[1]);
            }, knownLengthTarget: discovered.Target, knownLengthCommunication: communication,
            allowBoundedRandomReplacement: true, requireKernel: native, allowPrivateDifferentialReplacement: true);
    }

    [Fact]
    public async Task UnknownInitialRandomHandleEvictsEncryptsTruncatesAndFreezesExactStream()
    {
        const int page = V8FuseRandomWriteSession.PageBytes;
        var file = new V8FileDekContext(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1);
        var target = new V8PinnedReadScope(file, 1);
        Guid save = Guid.NewGuid();
        byte[] communication = "synthetic initial random writer"u8.ToArray(), group = RandomNumberGenerator.GetBytes(32);
        var enrollment = V8CommunicationIdentity.CreateEnrollment(communication, V8CommunicationIdentity.CreateSalt(), 1,
            file.DeploymentId, "initial-overlay-fixture");
        var pin = new V8SlotSignerPin(enrollment.Card.UserId, enrollment.Card.Fingerprint);
        var signed = V8NamespaceRecords.Seal("unknown-length.bin", group,
            new(file.DeploymentId, file.VolumeId, Guid.NewGuid(), null, file.FileId, 1, 1, 1, save),
            pin, communication, enrollment.Salt, 1);
        var reservation = new V8InitialOverlayReservation(target, Guid.NewGuid(), save, 12L * page, signed);
        using var login = new CancellationTokenSource();
        var stored = new Dictionary<Guid, byte[]>();
        bool drop = true, exactRetry = false; int publishes = 0, reads = 0;
        using var overlay = new V8InitialOverlaySession(reservation,
            (d, body, _) =>
            {
                if (stored.TryGetValue(d.Coordinate.CandidateId, out var old))
                {
                    Assert.True(old.AsSpan().SequenceEqual(body.Span));
                    exactRetry = true;
                }
                else stored.Add(d.Coordinate.CandidateId, body.ToArray());
                if (drop) { drop = false; throw new V8SequentialUnknownResultException(); }
                return Task.CompletedTask;
            },
            (d, _) => { reads++; return Task.FromResult(stored[d.Coordinate.CandidateId].ToArray()); });
        byte[] expected = new byte[8 * page + 7];
        byte[] bytes = [0x2D, 0x51, 0xC8, 0xF4];
        await using var session = new V8FuseRandomWriteSession(target, new(file, 0), 0,
            (_, _, _) => throw new InvalidOperationException("An uncommitted initial file has no baseline body."),
            () => { }, async (source, length, token) =>
            {
                publishes++;
                Assert.Equal(expected.Length, length);
                Assert.Equal(length, reservation.Freeze(length).Length);
                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                byte[] buffer = new byte[64 * 1024];
                long read = 0;
                while (true)
                {
                    int n = await source.ReadAsync(buffer, token);
                    if (n == 0) break;
                    read += n;
                    hash.AppendData(buffer.AsSpan(0, n));
                }
                Assert.Equal(length, read);
                Assert.Equal(SHA256.HashData(expected), hash.GetHashAndReset());
                CryptographicOperations.ZeroMemory(buffer);
                return target;
            }, login.Token, initialOverlay: overlay);
        for (int ordinal = 0; ordinal < 7; ordinal++)
        {
            await session.WriteAsync(bytes, (long)ordinal * page + 15);
            Assert.InRange(session.RetainedDirtyBytes, 0, 4 * page);
        }
        Assert.True(exactRetry);
        Assert.True(stored.Count >= 3);
        // Page one was evicted. Truncation retains only two bytes from its
        // four-byte edit. Reextension is sparse, never resurrects old suffix.
        await session.SetLengthAsync(page + 17);
        await session.SetLengthAsync(8L * page + 3);
        bytes.CopyTo(expected, 15);
        bytes.AsSpan(0, 2).CopyTo(expected.AsSpan(page + 15));
        byte[] check = new byte[4];
        Assert.Equal(4, await session.ReadAsync(check, page + 15));
        Assert.Equal(new byte[] { 0x2D, 0x51, 0, 0 }, check);
        Assert.True(reads > 0);
        await session.AppendAsync(bytes);
        bytes.CopyTo(expected, 8 * page + 3);
        Assert.Equal(expected.Length, session.Length);
        Assert.Equal(0, publishes);
        Assert.Equal(target, await session.FsyncAsync());
        Assert.Equal(target, await session.FsyncAsync());
        Assert.Equal(1, publishes);
        Assert.Equal(0, session.RetainedDirtyBytes);
        Console.WriteLine("V8_INITIAL_RANDOM_CLIENT_BOUNDED_4MIB_ENCRYPTED_EVICTION_EXACT_RETRY_SPARSE_TRUNCATE_APPEND_FSYNC");
    }

    [Fact]
    public async Task DefaultChangedCapRejectsSeventeenthBeforeOverlayStage()
    {
        const int page = V8FuseRandomWriteSession.PageBytes;
        var file = new V8FileDekContext(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1);
        var target = new V8PinnedReadScope(file, 3);
        using var login = new CancellationTokenSource();
        int staged = 0, published = 0;
        using var overlay = new V8PrivateOverlaySession(target, Guid.NewGuid(), Guid.NewGuid(), RandomNumberGenerator.GetBytes(32),
            (_, _, _) => { staged++; return Task.CompletedTask; },
            (_, _) => throw new InvalidOperationException("No reread expected."));
        await using var session = new V8FuseRandomWriteSession(target, new(file, 2), 32L * page,
            (_, bytes, _) => { bytes.Span.Clear(); return ValueTask.FromResult(bytes.Length); }, () => { },
            null, login.Token, publishDifferential: (_, _, _, _) => { published++; return Task.FromResult(target); },
            overlay: overlay);
        for (int ordinal = 0; ordinal < 16; ordinal++)
        {
            await session.WriteAsync(new byte[] { 1 }, (long)ordinal * page);
            Assert.InRange(session.RetainedDirtyBytes, 0, 4 * page);
        }
        int before = staged;
        await Assert.ThrowsAsync<V8FuseWriteLimitException>(() => session.WriteAsync(new byte[] { 2 }, 16L * page));
        Assert.Equal(before, staged);
        Assert.Equal(0, published);
        Assert.Equal(32L * page, session.Length);
        Console.WriteLine("V8_DELTA_DEFAULT_SEVENTEENTH_BEFORE_OVERLAY_STAGE_DENIED");
    }

    [Fact]
    public async Task OverlayTruncateReextendMustNotReviveEvictedSuffix()
    {
        const int page = 1024 * 1024;
        var file = new V8FileDekContext(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1);
        var target = new V8PinnedReadScope(file, 3);
        Guid save = Guid.NewGuid(), baseline = Guid.NewGuid();
        var stored = new Dictionary<Guid, byte[]>();
        using var login = new CancellationTokenSource();
        using var overlay = new V8PrivateOverlaySession(target, baseline, save, RandomNumberGenerator.GetBytes(32),
            (d, body, _) =>
            {
                stored.Add(d.Coordinate.CandidateId, body.ToArray());
                return Task.CompletedTask;
            },
            (d, _) => Task.FromResult(stored[d.Coordinate.CandidateId].ToArray()));
        int published = 0;
        await using var session = new V8FuseRandomWriteSession(target, new(file, 2), 8L * page,
            (_, bytes, _) => { bytes.Span.Fill(0x66); return ValueTask.FromResult(bytes.Length); }, () => { },
            null, login.Token, publishDifferential: (_, _, _, _) =>
            { published++; return Task.FromResult(target); }, maxDifferentialLength: 32L * page, overlay: overlay);
        for (int ordinal = 0; ordinal < 6; ordinal++)
        {
            byte[] bytes = new byte[page]; Array.Fill(bytes, (byte)(ordinal + 1));
            await session.WriteAsync(bytes, (long)ordinal * page);
            Assert.InRange(session.RetainedDirtyBytes, 0, 4 * page);
        }
        Assert.True(stored.Count >= 2);
        int candidates = stored.Count;
        await Assert.ThrowsAsync<V8FuseWriteLimitException>(() => session.SetLengthAsync(32L * page));
        Assert.Equal(8L * page, session.Length);
        Assert.Equal(candidates, stored.Count);
        await session.SetLengthAsync(100);
        await session.SetLengthAsync(1000);
        byte[] observed = new byte[1000];
        Assert.Equal(1000, await session.ReadAsync(observed, 0));
        Assert.All(observed[..100], b => Assert.Equal((byte)1, b));
        Assert.All(observed[100..], b => Assert.Equal((byte)0, b));
        Assert.Equal(0, published);
        await session.DisposeAsync();
        Assert.Equal(0, session.RetainedDirtyBytes);
        Assert.Equal(0, published);
        foreach (var body in stored.Values) CryptographicOperations.ZeroMemory(body);
        Console.WriteLine("V8_DELTA_OVERLAY_EVICTED_TRUNCATE_REEXTEND_ZERO_NO_PUBLICATION");
    }

    private static Task NativeSequentialReadbackAsync(CistaNasV8SigningIdentityClient client, V8OwnerVolumesSession owner,
        V8OwnOwnerVolume volume, V8ContactIdentityCard card, string name, byte[] volumePassword, long expectedLength,
        CancellationToken login, bool readOnly = false, long patchOffset = -1, byte[]? patch = null, bool overlay = false, bool expandedChanged = false)
        => WithNativeMountAsync(client, owner, volume, card, name, volumePassword, login, (projection, mount, path)
            => RunKernelAsync(mount, () => LinuxE2eeFuseMountHost.RunV8OwnerForeground(projection), async () =>
            {
                await using var reader = File.OpenRead(path);
                Assert.Equal(expectedLength, reader.Length);
                using var generated = new GeneratedBytes(expectedLength, patchOffset, patch, overlay, expandedChanged);
                byte[] sha = await SHA256.HashDataAsync(reader, login);
                Assert.Equal(SHA256.HashData(generated), sha);
                Console.WriteLine($"V8_SEQ_NATIVE_KERNEL_REMOUNT_FULL_SHA {Convert.ToHexString(sha)}");
                if (readOnly)
                {
                    Assert.True(projection.Options.ReadOnly);
                    Console.WriteLine($"V8_SEQ_NATIVE_INDEPENDENT_PAIR_RO_FULL_SHA {Convert.ToHexString(sha)}");
                }
            }), readOnly: readOnly);

    private static Task DifferentialRootRenameAsync(CistaNasV8SigningIdentityClient client, V8OwnerVolumesSession owner,
        V8OwnOwnerVolume volume, V8ContactIdentityCard card, string source, string destination,
        byte[] volumePassword, byte[] communication, long length, CancellationToken login, bool native)
        => WithNativeMountAsync(client, owner, volume, card, source, volumePassword, login,
            async (projection, mount, path) =>
            {
                if (native)
                {
                    await RunKernelAsync(mount, () => LinuxE2eeFuseMountHost.RunV8OwnerForeground(projection), async () =>
                    {
                        string renamed = Path.Combine(mount, destination);
                        Assert.True(File.Exists(path));
                        Assert.False(File.Exists(renamed));
                        Assert.Equal(0, NativeDifferentialRenameAt2(-100, path, -100, renamed, 1));
                        Assert.False(File.Exists(path));
                        using (var reopened = File.OpenRead(renamed))
                        using (var generated = new GeneratedBytes(length))
                        {
                            Assert.Equal(length, reopened.Length);
                            Assert.Equal(SHA256.HashData(generated), SHA256.HashData(reopened));
                        }
                        await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                        Console.WriteLine($"V8_NATIVE_DIFFERENTIAL_ROOT_RENAME_G5 FULL_SHA BYTES={length} NO_REPLACE");
                    });
                }
                else
                {
                    await projection.RenameAsync(source, destination, replace: false, login);
                    Assert.Equal(destination, Assert.Single(await projection.ReadDirAsync("", login)).Name);
                    Console.WriteLine("V8_MANAGED_DIFFERENTIAL_ROOT_RENAME_G5");
                }
            }, knownLengthCommunication: communication, requireKernel: native, allowRootRename: true);

    private static async Task DifferentialRootUnlinkAsync(CistaNasV8SigningIdentityClient client, V8OwnerVolumesSession owner,
        V8OwnOwnerVolume volume, V8ContactIdentityCard card, string name, byte[] volumePassword,
        byte[] communication, CancellationToken login, bool native, long generation = 5)
    {
        await WithNativeMountAsync(client, owner, volume, card, name, volumePassword, login,
            async (projection, mount, path) =>
            {
                if (native)
                {
                    await RunKernelAsync(mount, () => LinuxE2eeFuseMountHost.RunV8OwnerForeground(projection), () =>
                    {
                        Assert.True(File.Exists(path));
                        Assert.Equal(0, NativeDifferentialUnlink(path));
                        Assert.False(File.Exists(path));
                        Assert.Equal(-1, NativeDifferentialUnlink(path));
                        Assert.Equal(2, Marshal.GetLastPInvokeError()); // ENOENT
                        return Task.CompletedTask;
                    });
                }
                else
                {
                    await projection.UnlinkAsync(name, login);
                    Assert.Empty(await projection.ReadDirAsync("", login));
                    await Assert.ThrowsAsync<FileNotFoundException>(() => projection.UnlinkAsync(name, login));
                }
            }, knownLengthCommunication: communication, requireKernel: native, allowRootUnlink: true);
        // New independently acquired namespace projection, not a cached local removal.
        await WithNativeMountAsync(client, owner, volume, card, name, volumePassword, login,
            async (projection, mount, path) =>
            {
                if (native)
                {
                    await RunKernelAsync(mount, () => LinuxE2eeFuseMountHost.RunV8OwnerForeground(projection), () =>
                    {
                        Assert.False(File.Exists(path));
                        Assert.Empty(Directory.GetFileSystemEntries(mount));
                        Console.WriteLine($"V8_NATIVE_DIFFERENTIAL_ROOT_UNLINK_G{generation} REMOUNT_NO_PATH ENOENT");
                        return Task.CompletedTask;
                    });
                }
                else
                {
                    Assert.Empty(await projection.ReadDirAsync("", login));
                    Console.WriteLine($"V8_MANAGED_DIFFERENTIAL_ROOT_UNLINK_G{generation} REMOUNT_NO_PATH");
                }
            }, readOnly: true, requireKernel: native);
    }

    [DllImport("libc", EntryPoint = "renameat2", SetLastError = true)]
    private static extern int NativeDifferentialRenameAt2(int olddirfd, [MarshalAs(UnmanagedType.LPUTF8Str)] string oldpath,
        int newdirfd, [MarshalAs(UnmanagedType.LPUTF8Str)] string newpath, uint flags);

    [DllImport("libc", EntryPoint = "unlink", SetLastError = true)]
    private static extern int NativeDifferentialUnlink([MarshalAs(UnmanagedType.LPUTF8Str)] string path);

    private static async Task WithNativeMountAsync(CistaNasV8SigningIdentityClient client, V8OwnerVolumesSession owner,
        V8OwnOwnerVolume volume, V8ContactIdentityCard card, string name, byte[] volumePassword, CancellationToken login,
        Func<V8FuseNamedProjection, string, string, Task> run, bool readOnly = false,
        V8PinnedReadScope? knownLengthTarget = null, byte[]? knownLengthCommunication = null,
        Func<Guid>? allocateKnownLengthOperation = null, bool allowBoundedRandomReplacement = false, bool requireKernel = true,
        bool allowPrivateDifferentialReplacement = false, bool allowRootRename = false, bool allowRootUnlink = false, bool allowVolumeDifferentialReplacement = false, bool allowRootCreate = false, bool allowRootMkdir = false, bool allowNestedMkdir = false, bool allowNestedFileCreate = false, bool allowFileMove = false, bool allowFileUnlink = false, bool allowDirectoryMutation = false, bool allowFileReplace = false, bool allowInitialOverlayCreate = false, bool resolvedStreams = false)
    {
        Assert.True(OperatingSystem.IsLinux() && (!requireKernel || File.Exists("/dev/fuse")));
        string runnerTemp = Environment.GetEnvironmentVariable("RUNNER_TEMP")
            ?? (requireKernel ? throw new InvalidOperationException() : Path.GetTempPath());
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
                knownLengthTarget: knownLengthTarget, allocateKnownLengthOperation: allocateKnownLengthOperation,
                allowBoundedRandomReplacement: allowBoundedRandomReplacement,
                allowPrivateDifferentialReplacement: allowPrivateDifferentialReplacement,
                allowVolumeDifferentialReplacement: allowVolumeDifferentialReplacement, allowRootCreate: allowRootCreate,
                allowRootMkdir: allowRootMkdir, allowNestedMkdir: allowNestedMkdir, allowNestedFileCreate: allowNestedFileCreate, allowFileMove: allowFileMove, allowFileUnlink: allowFileUnlink, allowDirectoryMutation: allowDirectoryMutation,
                allowRootRenameWithoutReplacement: allowRootRename, allowRootUnlink: allowRootUnlink, allowFileReplace: allowFileReplace, allowInitialOverlayCreate: allowInitialOverlayCreate, resolvedStreams: resolvedStreams);
            await run(adapter.Projection, mount.FullName, Path.Combine(mount.FullName, name));
        }
        finally
        {
            if (!requireKernel || await MountToolAsync("mountpoint", "-q", mount.FullName) != 0) state.Delete(recursive: true);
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
            Assert.Equal(32, await MountToolAsync("mountpoint", "-q", mount));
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
