using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using CistaNAS.FileSystem.Fuse;
using CistaNAS.Shared.Crypto.V8;
using Microsoft.Win32.SafeHandles;

namespace CistaNAS.Fuse.Tests;

[Collection("Linux kernel mounts")]
public sealed class V8FuseNamedProjectionTests
{
    [Fact]
    public void AliasesAndUncheckedNamespacesFailClosed()
    {
        if (!OperatingSystem.IsLinux()) return;
        using var source = new NamedFiles();
        string mount = Path.GetTempPath();
        Assert.Throws<NotSupportedException>(() => new V8FuseNamedProjection(mount, false,
            source.Bindings, source.Resolve, source.OpenAsync));
        var first = source.Bindings[0];
        var second = source.Bindings[1];
        Assert.Throws<InvalidDataException>(() => source.Create(mount, [first, second with { Path = "LEFT/same.bin" }]));
        Assert.Throws<InvalidDataException>(() => source.Create(mount, [first, second with { Path = "left" }]));
        Assert.Throws<InvalidDataException>(() => source.Create(mount, [first, first with { Path = "elsewhere.bin" }]));
        Assert.Throws<ArgumentException>(() => source.Create(mount, [first with { Path = "left/../same.bin" }]));
        Assert.Throws<ArgumentException>(() => source.Create(mount, [first with { Path = "left/CON.txt" }]));
        Assert.Throws<ArgumentException>(() => source.Create(mount, [first with { Path = "left/e\u0301.txt" }]));
    }

    [Fact]
    public async Task SwappedFileAndGenerationRollbackNeverReachWriteHandle()
    {
        if (!OperatingSystem.IsLinux()) return;
        using var source = new NamedFiles();
        var first = source.Bindings[0];
        var other = source.Bindings[1];
        var scenario = new V8FuseNamedProjection.VerifiedState(other.MinimumScope, 4);
        await using var mount = new V8FuseNamedProjection(Path.GetTempPath(), true, source.Bindings,
            _ => scenario, source.OpenAsync);
        await Assert.ThrowsAsync<InvalidDataException>(() => mount.OpenAsync(first.Path, true, false, false));
        scenario = new(first.MinimumScope with { ContentGeneration = 2 }, 4);
        Assert.Equal(4L, (await mount.GetAttrAsync(first.Path)).Length);
        scenario = new(first.MinimumScope, 4);
        await Assert.ThrowsAsync<CistaNAS.FileSystem.E2eeConflictException>(
            () => mount.OpenAsync(first.Path, true, false, false));
        await Assert.ThrowsAsync<NotSupportedException>(() => mount.OpenAsync("left/new.bin", true, true, false));
        Assert.Equal(0, source.OpenCount);
    }

    [Fact]
    public async Task VerifiedEmptyNamespaceRemountHasRootButNoFiles()
    {
        if (!OperatingSystem.IsLinux()) return;
        using var login = new CancellationTokenSource();
        Assert.Throws<ArgumentException>(() => new V8FuseNamedProjection(Path.GetTempPath(), true, [],
            _ => throw new InvalidOperationException(), (_, _) => throw new InvalidOperationException(), login.Token));
        await using var projection = new V8FuseNamedProjection(Path.GetTempPath(), true, [],
            _ => throw new InvalidOperationException("No file may resolve."),
            (_, _) => throw new InvalidOperationException("No file may open."), login.Token,
            authenticatedDirectories: [], openRead: (_, _) => throw new InvalidOperationException("No file may read."),
            readOnly: true, allowVerifiedEmptyNamespace: true);
        Assert.Empty(await projection.ReadDirAsync("/"));
        await Assert.ThrowsAsync<FileNotFoundException>(() => projection.GetAttrAsync("deleted.bin"));
        login.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => projection.ReadDirAsync("/"));
    }

    [Fact]
    public async Task CanceledLoginStopsPrivateNamedProjection()
    {
        if (!OperatingSystem.IsLinux()) return;
        using var source = new NamedFiles();
        using var login = new CancellationTokenSource();
        await using var mount = new V8FuseNamedProjection(Path.GetTempPath(), true,
            source.Bindings, source.Resolve, source.OpenAsync, login.Token);
        Assert.NotEmpty(await mount.ReadDirAsync("/"));
        login.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => mount.ReadDirAsync("/"));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => mount.GetAttrAsync("left"));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => mount.OpenAsync("left/same.bin", true, false, false));
        Assert.Equal(0, source.OpenCount);
    }

    [Fact]
    public async Task EnabledRootCreateAppearsOnlyAfterDurableFlush()
    {
        if (!OperatingSystem.IsLinux()) return;
        using var login = new CancellationTokenSource();
        var file = new V8FileDekContext(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1);
        V8FuseNamedProjection.VerifiedState? visible = null;
        int publications = 0;
        await using var mount = new V8FuseNamedProjection(Path.GetTempPath(), true, [],
            _ => visible, (_, _) => throw new InvalidOperationException("No existing handle needed."), login.Token,
            (name, _) =>
            {
                Assert.Equal("root.bin", name);
                return Task.FromResult(new V8FuseNamedProjection.NewFile(file, new(16,
                    ReadOnlyMemory<byte>.Empty, 0, login.Token, (image, expected, operation, _) =>
                    {
                        Assert.NotEqual(Guid.Empty, operation);
                        Assert.Equal(0, expected);
                        return Task.FromResult<Func<CancellationToken, Task<long>>>(_ =>
                        {
                            publications++;
                            visible = new(new(file, 1), image.Length);
                            return Task.FromResult(1L);
                        });
                    })));
            });
        await Assert.ThrowsAsync<NotSupportedException>(
            () => mount.OpenAsync("nested/root.bin", true, true, false));
        ulong abandoned = await mount.OpenAsync("root.bin", true, true, false, exclusive: true);
        await mount.ReleaseAsync(abandoned);
        Assert.Equal(0, publications);
        Assert.Empty(await mount.ReadDirAsync("/"));
        ulong untouched = await mount.OpenAsync("root.bin", true, true, false, exclusive: true);
        Assert.Empty(await mount.ReadDirAsync("/"));
        await mount.FsyncAsync(untouched);
        await mount.FlushAsync(untouched);
        Assert.Equal(1, publications);
        Assert.Equal("root.bin", Assert.Single(await mount.ReadDirAsync("/")).Name);
        Assert.Equal(0, (await mount.GetAttrAsync("root.bin")).Length);
        await mount.ReleaseAsync(untouched);
        await Assert.ThrowsAsync<CistaNAS.FileSystem.E2eeFileExistsException>(
            () => mount.OpenAsync("ROOT.bin", true, true, false, exclusive: true));
    }

    [Fact]
    public async Task ScopedPendingCreatesReserveNamespaceSlotsUntilConfirmedOrReleased()
    {
        if (!OperatingSystem.IsLinux()) return;
        using var login = new CancellationTokenSource();
        var deployment = Guid.NewGuid();
        var volume = Guid.NewGuid();
        var visible = new Dictionary<Guid, V8FuseNamedProjection.VerifiedState>();
        int opened = 0, published = 0, directories = 0;
        var existing = Enumerable.Range(0, V8NamespaceProjection.MaxEntries - 2)
            .Select(i => "directory-" + i).ToArray();
        await using var projection = new V8FuseNamedProjection(Path.GetTempPath(), true, [],
            b => visible.GetValueOrDefault(b.MinimumScope.File.FileId),
            (_, _) => throw new InvalidOperationException("No existing writer needed."), login.Token,
            createRoot: (_, _) =>
            {
                opened++;
                var file = new V8FileDekContext(deployment, volume, Guid.NewGuid(), 1);
                return Task.FromResult(new V8FuseNamedProjection.NewFile(file, new(16, ReadOnlyMemory<byte>.Empty,
                    0, login.Token, (image, expected, operation, _) =>
                    {
                        Assert.Equal(0, expected);
                        Assert.NotEqual(Guid.Empty, operation);
                        return Task.FromResult<Func<CancellationToken, Task<long>>>(_ =>
                        {
                            published++;
                            visible.Add(file.FileId, new(new(file, 1), image.Length));
                            return Task.FromResult(1L);
                        });
                    })));
            },
            authenticatedDirectories: existing,
            mkdirRoot: (_, _) => { directories++; return Task.CompletedTask; },
            openRandom: (_, _) => throw new InvalidOperationException("No rebase needed."),
            allowConsecutiveDifferential: true, allowVolumeDifferential: true);

        ulong first = await projection.OpenAsync("left.bin", true, true, false, exclusive: true);
        ulong second = await projection.OpenAsync("right.bin", true, true, false, exclusive: true);
        Assert.Equal(existing.Length, (await projection.ReadDirAsync("/")).Count);
        Assert.Equal(32, projection.RetainedInitialPlainCapacityBytes);
        await Assert.ThrowsAsync<V8FuseWriteLimitException>(() => projection.MkdirAsync("full"));
        Assert.Equal(0, directories);
        await projection.ReleaseAsync(second);
        Assert.True(projection.HasActiveHandle);
        Assert.Equal(16, projection.RetainedInitialPlainCapacityBytes);
        Assert.Equal(0, published);
        await projection.MkdirAsync("space-reused");
        Assert.Equal(1, directories);
        // One free handle slot is not a free name slot.
        await Assert.ThrowsAsync<V8FuseWriteLimitException>(() => projection.OpenAsync("right.bin", true, true, false, exclusive: true));
        Assert.Equal(2, opened);
        await projection.WriteAsync(first, new byte[] { 1, 2, 3 }, 0);
        await projection.FsyncAsync(first);
        Assert.Equal(1, published);
        Assert.Equal(V8NamespaceProjection.MaxEntries, (await projection.ReadDirAsync("/")).Count);
        Assert.Equal(3L, (await projection.GetAttrAsync("left.bin")).Length);
        await Assert.ThrowsAsync<FileNotFoundException>(() => projection.GetAttrAsync("right.bin"));
        await projection.ReleaseAsync(first);
        Assert.False(projection.HasActiveHandle);
        Assert.Equal(0, projection.RetainedInitialPlainCapacityBytes);
        await Assert.ThrowsAsync<V8FuseWriteLimitException>(() => projection.OpenAsync("full.bin", true, true, false, exclusive: true));
        Assert.Equal(2, opened);
    }

    [Fact]
    public async Task KnownAndNewEmptyDirectoriesAreVisibleOnlyAfterAcknowledgement()
    {
        if (!OperatingSystem.IsLinux()) return;
        using var login = new CancellationTokenSource();
        var finish = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var projection = new V8FuseNamedProjection(Path.GetTempPath(), true, [],
            _ => null, (_, _) => throw new InvalidOperationException("No file handles are opened."), login.Token,
            authenticatedDirectories: ["prior"],
            mkdirRoot: async (name, ct) =>
            {
                Assert.Equal("new", name);
                entered.TrySetResult();
                await finish.Task.WaitAsync(ct);
            });
        Assert.Empty(await projection.ReadDirAsync("/prior"));
        var make = projection.MkdirAsync("/new");
        try
        {
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal("prior", Assert.Single(await projection.ReadDirAsync("/")).Name);
        }
        finally { finish.TrySetResult(); }
        await make;
        Assert.Empty(await projection.ReadDirAsync("/new"));
        await Assert.ThrowsAsync<NotSupportedException>(() => projection.MkdirAsync("/new/subdir"));
        await Assert.ThrowsAsync<CistaNAS.FileSystem.E2eeFileExistsException>(() => projection.MkdirAsync("/NEW"));
    }

    [Fact]
    public async Task ActiveRandomResizeIsVisibleInLocalPathStatsButNotCommittedUntilFsync()
    {
        if (!OperatingSystem.IsLinux()) return;
        using var login = new CancellationTokenSource();
        var file = new V8FileDekContext(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1);
        var prior = new V8PinnedReadScope(file, 2);
        var target = new V8PinnedReadScope(file, 3);
        var committed = new V8FuseNamedProjection.VerifiedState(prior, 4);
        int publications = 0;
        await using var projection = new V8FuseNamedProjection(Path.GetTempPath(), true,
            [new("note.bin", prior)], _ => committed,
            (_, _) => throw new InvalidOperationException("The private random path must be selected."), login.Token,
            knownLengthTarget: target, openKnownLength: (_, _) => throw new InvalidOperationException(),
            openRandom: (state, _) => Task.FromResult(new V8FuseRandomWriteSession(target, state.Scope,
                state.Length, (offset, bytes, _) =>
                {
                    bytes.Span.Clear();
                    return ValueTask.FromResult(bytes.Length);
                }, () => { }, async (body, length, ct) =>
                {
                    byte[] result = new byte[checked((int)length)];
                    await body.ReadExactlyAsync(result, ct);
                    publications++;
                    committed = new(target, length);
                    return target;
                }, login.Token)));

        ulong abandoned = await projection.OpenExistingAsync("note.bin", true, false, false);
        await projection.TruncateAsync(abandoned, 2);
        Assert.Equal(2, projection.GetOpenFileAttr(abandoned).Length);
        Assert.Equal(2, (await projection.GetAttrAsync("note.bin")).Length);
        Assert.Equal(2, Assert.Single(await projection.ReadDirAsync("/")).Length);
        Assert.Equal(4, committed.Length);
        Assert.Equal(2, committed.Scope.ContentGeneration);
        await projection.ReleaseAsync(abandoned);
        Assert.Equal(4, (await projection.GetAttrAsync("note.bin")).Length);
        Assert.Equal(4, Assert.Single(await projection.ReadDirAsync("/")).Length);
        Assert.Equal(0, publications);

        ulong handle = await projection.OpenExistingAsync("note.bin", true, false, false);
        await projection.TruncateAsync(handle, 1);
        await projection.TruncateAsync(handle, 7);
        Assert.Equal(7, projection.GetOpenFileAttr(handle).Length);
        Assert.Equal(7, (await projection.GetAttrAsync("note.bin")).Length);
        Assert.Equal(7, Assert.Single(await projection.ReadDirAsync("/")).Length);
        Assert.Equal(4, committed.Length);
        await projection.FsyncAsync(handle);
        Assert.Equal(1, publications);
        Assert.Equal(target, committed.Scope);
        Assert.Equal(7, committed.Length);
        await projection.ReleaseAsync(handle);
        Assert.Equal(7, (await projection.GetAttrAsync("note.bin")).Length);
    }

    [KernelFuseFact]
    [Trait("Category", "RequiresKernelFuse")]
    public async Task KernelKeepsEqualLeafNamesInSeparateDirectoriesAcrossOverwriteAndRemount()
    {
        using var source = new NamedFiles();
        var state = Directory.CreateTempSubdirectory("cistanas-v8-named-");
        var mount = state.CreateSubdirectory("mount");
        string left = Path.Combine(mount.FullName, "left", "same.bin");
        string right = Path.Combine(mount.FullName, "right", "same.bin");
        byte[] leftExpected = [1, 9, 3, 4];
        byte[] rightExpected = [5, 6, 7, 8];
        try
        {
            await WithMount(async adapter =>
            {
                Assert.Equal(new[] { "left", "right" }, Directory.GetDirectories(mount.FullName).Select(Path.GetFileName).Order().ToArray());
                Assert.Equal("same.bin", Path.GetFileName(Assert.Single(Directory.GetFiles(Path.GetDirectoryName(left)!))));
                Assert.Equal("same.bin", Path.GetFileName(Assert.Single(Directory.GetFiles(Path.GetDirectoryName(right)!))));
                Assert.Throws<IOException>(() => File.OpenHandle(Path.Combine(mount.FullName, "left", "new.bin"),
                    FileMode.CreateNew, FileAccess.Write, FileShare.None));
                using (var fd = File.OpenHandle(left, FileMode.Open, FileAccess.Write, FileShare.None))
                {
                    await RandomAccess.WriteAsync(fd, new byte[] { 9 }, 1);
                    Assert.Equal(0, NativeFsync(fd));
                }
                await WaitRelease(adapter);
                Assert.Equal(leftExpected, source.Read(0));
                Assert.Equal(rightExpected, source.Read(1));
                Assert.Single(source.WrittenIds);
            });
            await WithMount(async adapter =>
            {
                byte[] actual = await File.ReadAllBytesAsync(left);
                await WaitRelease(adapter);
                byte[] unchanged = await File.ReadAllBytesAsync(right);
                await WaitRelease(adapter);
                Assert.Equal(leftExpected, actual);
                Assert.Equal(rightExpected, unchanged);
                Assert.Equal(SHA256.HashData(leftExpected), SHA256.HashData(actual));
                Assert.Equal(SHA256.HashData(rightExpected), SHA256.HashData(unchanged));
                Assert.Single(source.WrittenIds);
                Console.WriteLine("V8 named fixture remount: two separately bound file IDs, 4 byte SHA matches each; synthetic trusted name map and data.");
            });
            // Repeated attachment/teardown must not leave a native loop alive.
            // Every remount reads both independently bound files in full.
            for (int repeat = 0; repeat < 4; repeat++)
            {
                await WithMount(async adapter =>
                {
                    Assert.Equal(leftExpected, await File.ReadAllBytesAsync(left));
                    await WaitRelease(adapter);
                    Assert.Equal(rightExpected, await File.ReadAllBytesAsync(right));
                    await WaitRelease(adapter);
                });
                Assert.Equal(32, await ExecAsync("mountpoint", "-q", mount.FullName));
            }
            Console.WriteLine("V8_NAMED_NATIVE_REPEATED_DETACH_6");
        }
        finally
        {
            if (await ExecAsync("mountpoint", "-q", mount.FullName) == 32) state.Delete(recursive: true);
        }

        async Task WithMount(Func<V8FuseNamedProjection, Task> body)
        {
            await using var adapter = source.Create(mount.FullName);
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
                        throw new IOException("Linux FUSE exited before mounting the named fixture.");
                    }
                    await Task.Delay(50, timeout.Token);
                }
                await body(adapter).WaitAsync(TimeSpan.FromSeconds(20));
            }
            finally
            {
                if (await ExecAsync("mountpoint", "-q", mount.FullName) == 0)
                    Assert.Equal(0, await ExecAsync("fusermount3", "-u", mount.FullName));
                await loop.WaitAsync(TimeSpan.FromSeconds(10));
                Assert.Equal(32, await ExecAsync("mountpoint", "-q", mount.FullName));
            }
        }

        static async Task WaitRelease(V8FuseNamedProjection adapter)
        {
            using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            while (adapter.HasActiveHandle) await Task.Delay(10, stop.Token);
        }
    }

    private sealed class NamedFiles : IDisposable
    {
        private readonly object _gate = new();
        private readonly CancellationTokenSource _login = new();
        private readonly Dictionary<Guid, (V8PinnedReadScope Scope, byte[] Bytes)> _state = new();
        private int _opens;
        internal List<Guid> WrittenIds { get; } = [];
        internal int OpenCount => Volatile.Read(ref _opens);
        internal V8FuseNamedProjection.Binding[] Bindings { get; }

        internal NamedFiles()
        {
            Guid deployment = Guid.NewGuid(), volume = Guid.NewGuid();
            V8PinnedReadScope left = new(new(deployment, volume, Guid.NewGuid(), 1), 1);
            V8PinnedReadScope right = new(new(deployment, volume, Guid.NewGuid(), 1), 1);
            Bindings = [new("left/same.bin", left), new("right/same.bin", right)];
            _state[left.File.FileId] = (left, [1, 2, 3, 4]);
            _state[right.File.FileId] = (right, [5, 6, 7, 8]);
        }

        internal V8FuseNamedProjection Create(string root, V8FuseNamedProjection.Binding[]? bindings = null)
            => new(root, true, bindings ?? Bindings, Resolve, OpenAsync);

        internal V8FuseNamedProjection.VerifiedState? Resolve(V8FuseNamedProjection.Binding name)
        {
            lock (_gate) return _state.TryGetValue(name.MinimumScope.File.FileId, out var result)
                ? new(result.Scope, result.Bytes.LongLength) : null;
        }

        internal Task<V8FuseWriteCoordinator> OpenAsync(V8FuseNamedProjection.VerifiedState target, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            lock (_gate)
            {
                Guid id = target.Scope.File.FileId;
                var current = _state[id];
                Assert.Equal(current.Scope, target.Scope);
                Interlocked.Increment(ref _opens);
                return Task.FromResult(new V8FuseWriteCoordinator(16, current.Bytes, current.Scope.ContentGeneration,
                    _login.Token, (image, expected, _, _) =>
                    {
                        byte[] frozen = image.ToArray();
                        return Task.FromResult<Func<CancellationToken, Task<long>>>(stop =>
                        {
                            stop.ThrowIfCancellationRequested();
                            lock (_gate)
                            {
                                Assert.Equal(expected, _state[id].Scope.ContentGeneration);
                                _state[id] = (_state[id].Scope with { ContentGeneration = expected + 1 }, frozen);
                                WrittenIds.Add(id);
                                return Task.FromResult(expected + 1);
                            }
                        });
                    }));
            }
        }

        internal byte[] Read(int ordinal)
        {
            lock (_gate) return _state[Bindings[ordinal].MinimumScope.File.FileId].Bytes.ToArray();
        }

        public void Dispose() => _login.Dispose();
    }

    [DllImport("libc", EntryPoint = "fsync", SetLastError = true)]
    private static extern int NativeFsync(SafeFileHandle fd);

    private static async Task<int> ExecAsync(string executable, params string[] args)
    {
        var start = new ProcessStartInfo(executable) { UseShellExecute = false };
        foreach (string arg in args) start.ArgumentList.Add(arg);
        using var process = Process.Start(start) ?? throw new IOException("Could not start the fixture command.");
        await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
        return process.ExitCode;
    }
}
