using CistaNAS.FileSystem.Fuse;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Fuse.Tests;

public sealed class V8FuseRandomWriteSessionTests
{
    private const int Page = V8FuseRandomWriteSession.PageBytes;
    private static V8PinnedReadScope Prior() => new(new(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1), 2);
    private static byte[] Baseline(int length) => Enumerable.Range(0, length).Select(i => unchecked((byte)(i * 53 + 11))).ToArray();

    private static V8FuseRandomWriteSession Open(V8PinnedReadScope prior, byte[] data, CancellationToken lifetime,
        Func<Stream, long, CancellationToken, Task<V8PinnedReadScope>> publish, Action? release = null,
        Action? read = null) => new(new(prior.File, prior.ContentGeneration + 1), prior, data.Length,
        (offset, destination, ct) =>
        {
            ct.ThrowIfCancellationRequested();
            read?.Invoke();
            int n = Math.Min(destination.Length, Math.Min(8192, data.Length - (int)offset));
            data.AsMemory((int)offset, n).CopyTo(destination);
            return ValueTask.FromResult(n);
        }, release ?? (() => { }), publish, lifetime);

    [Fact]
    public async Task RandomPartialWritesAcrossPagesAndTruncateExtensionPublishExactImage()
    {
        using var login = new CancellationTokenSource();
        var prior = Prior();
        byte[] data = Baseline(5 * Page + 19);
        var expected = new byte[5 * Page + 37];
        data.AsSpan(0, 5 * Page + 9).CopyTo(expected);
        byte[] cross = [0x71, 0x62, 0x53, 0x44];
        cross.CopyTo(expected, Page - 2);
        byte[] tail = [0x31, 0x22, 0x13];
        tail.CopyTo(expected, 5 * Page + 35 - 1);
        int publications = 0, releases = 0;
        await using var session = Open(prior, data, login.Token, async (body, length, ct) =>
        {
            publications++;
            Assert.Equal(expected.LongLength, length);
            byte[] actual = new byte[expected.Length];
            await body.ReadExactlyAsync(actual, ct);
            Assert.Equal(expected, actual);
            Assert.Equal(0, await body.ReadAsync(new byte[1], ct));
            return new(prior.File, prior.ContentGeneration + 1);
        }, () => releases++);

        Assert.Equal(0, session.RetainedDirtyBytes);
        await session.WriteAsync(cross, Page - 2);
        Assert.Equal(2 * Page, session.RetainedDirtyBytes);
        byte[] observed = new byte[4];
        Assert.Equal(4, await session.ReadAsync(observed, Page - 2));
        Assert.Equal(cross, observed);
        await session.SetLengthAsync(5 * Page + 9);
        await session.SetLengthAsync(expected.Length);
        byte[] discarded = new byte[28];
        Assert.Equal(28, await session.ReadAsync(discarded, 5 * Page + 9));
        Assert.All(discarded, b => Assert.Equal(0, b));
        await session.WriteAsync(tail, 5 * Page + 34);
        Assert.Equal(3 * Page, session.RetainedDirtyBytes);
        Assert.Equal(0, publications);
        var result = await session.FsyncAsync();
        Assert.Equal(new V8PinnedReadScope(prior.File, 3), result);
        Assert.Equal(result, await session.FsyncAsync());
        Assert.Equal(1, publications);
        Assert.Equal(0, session.RetainedDirtyBytes);
        Assert.Equal(1, releases);
        await Assert.ThrowsAsync<IOException>(() => session.WriteAsync(new byte[1], 0));
    }

    [Fact]
    public async Task ConsecutiveHandleReopensOnlyAfterAcknowledgedFsyncAndRebasesSameHandle()
    {
        using var login = new CancellationTokenSource();
        var prior = Prior();
        byte[] committed = [1, 2, 3];
        int publications = 0, reopens = 0;
        V8FuseRandomWriteSession OpenGeneration(V8PinnedReadScope baseline)
        {
            byte[] snapshot = committed.ToArray();
            var target = new V8PinnedReadScope(baseline.File, baseline.ContentGeneration + 1);
            return new(target, baseline, snapshot.Length,
                (offset, destination, ct) =>
                {
                    int n = Math.Min(destination.Length, snapshot.Length - (int)offset);
                    snapshot.AsMemory((int)offset, n).CopyTo(destination);
                    return ValueTask.FromResult(n);
                }, () => { }, publish: null, login: login.Token,
                publishDifferential: async (length, changed, read, ct) =>
                {
                    Assert.Equal(new[] { 0 }, changed);
                    committed = await read(0, (int)length, ct);
                    publications++;
                    return target;
                });
        }
        await using var handle = new V8FuseConsecutiveRandomHandle(OpenGeneration(prior), (scope, length, _) =>
        {
            Assert.Equal(committed.Length, length);
            reopens++;
            return Task.FromResult(OpenGeneration(scope));
        }, login.Token);
        await handle.AppendAsync(new byte[] { 4 });
        var g3 = await handle.FsyncAsync();
        Assert.Equal(3, g3.ContentGeneration);
        Assert.Equal(g3, await handle.FsyncAsync());
        Assert.Equal(0, reopens);
        await handle.AppendAsync(new byte[] { 5 });
        Assert.Equal(1, reopens);
        Assert.Equal(5, handle.Length);
        var g4 = await handle.FsyncAsync();
        Assert.Equal(4, g4.ContentGeneration);
        Assert.Equal(2, publications);
        Assert.Equal(new byte[] { 1, 2, 3, 4, 5 }, committed);
        byte[] result = new byte[5];
        Assert.Equal(5, await handle.ReadAsync(result, 0));
        Assert.Equal(committed, result);
        Assert.Equal(2, reopens);
        Assert.Equal(g4, await handle.FsyncAsync());
        Assert.Equal(2, publications);
    }

    [Fact]
    public async Task ConsecutiveCanceledFsyncWaitRejoinsOriginalCommitBeforeRebase()
    {
        using var login = new CancellationTokenSource();
        using var request = new CancellationTokenSource();
        var prior = Prior();
        int publications = 0, reopens = 0;
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var complete = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var handle = new V8FuseConsecutiveRandomHandle(
            new(new(prior.File, 3), prior, 0, (_, _, _) => ValueTask.FromResult(0), () => { },
                publish: null, login: login.Token, publishDifferential: async (_, _, read, ct) =>
                {
                    publications++;
                    entered.TrySetResult();
                    await complete.Task.WaitAsync(ct);
                    Assert.Equal(new byte[] { 1 }, await read(0, 1, ct));
                    return new(prior.File, 3);
                }), (scope, length, _) =>
                {
                    reopens++;
                    Assert.Equal(1, length);
                    return Task.FromResult(new V8FuseRandomWriteSession(new(scope.File, 4), scope, 1,
                        (_, destination, _) => { destination.Span[0] = 1; return ValueTask.FromResult(1); },
                        () => { }, publish: null, login: login.Token,
                        publishDifferential: (_, _, _, _) => throw new InvalidOperationException("No second fsync expected.")));
                }, login.Token);
        await handle.AppendAsync(new byte[] { 1 });
        var waiting = handle.FsyncAsync(request.Token);
        await entered.Task;
        request.Cancel();
        try { await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiting); }
        finally { complete.TrySetResult(); }
        Assert.Equal(0, reopens);
        Assert.Equal(new V8PinnedReadScope(prior.File, 3), await handle.FsyncAsync());
        Assert.Equal(1, publications);
        await handle.AppendAsync(new byte[] { 2 });
        Assert.Equal(1, reopens);
        Assert.Equal(2, handle.Length);
    }

    [Fact]
    public async Task ConsecutiveHandleNeverRebasesUnconfirmedFrozenPublication()
    {
        using var login = new CancellationTokenSource();
        var prior = Prior();
        int calls = 0, reopens = 0;
        await using var handle = new V8FuseConsecutiveRandomHandle(
            new(new(prior.File, 3), prior, 0, (_, _, _) => ValueTask.FromResult(0), () => { },
                publish: null, login: login.Token, publishDifferential: (_, _, _, _) =>
                {
                    calls++;
                    return Task.FromException<V8PinnedReadScope>(new IOException("Unconfirmed."));
                }),
            (_, _, _) =>
            {
                reopens++;
                throw new InvalidOperationException("An ambiguous publication cannot be rebased.");
            }, login.Token);
        await handle.AppendAsync(new byte[] { 1 });
        await Assert.ThrowsAsync<IOException>(() => handle.FsyncAsync());
        await Assert.ThrowsAsync<IOException>(() => handle.FsyncAsync());
        await Assert.ThrowsAsync<IOException>(() => handle.AppendAsync(new byte[] { 2 }));
        Assert.Equal(1, calls);
        Assert.Equal(0, reopens);
    }

    [Fact]
    public async Task DifferentialAppendSelectsCurrentEofUnderGateAndSurvivesTruncate()
    {
        using var login = new CancellationTokenSource();
        var prior = Prior();
        byte[] initial = Baseline(8);
        await using var session = new V8FuseRandomWriteSession(new(prior.File, 3), prior, initial.Length,
            (offset, destination, ct) =>
            {
                ct.ThrowIfCancellationRequested();
                int n = Math.Min(destination.Length, initial.Length - (int)offset);
                initial.AsMemory((int)offset, n).CopyTo(destination);
                return ValueTask.FromResult(n);
            }, () => { }, publish: null, login: login.Token,
            publishDifferential: async (length, changed, read, ct) =>
            {
                Assert.Equal(6, length);
                Assert.Equal(new[] { 0 }, changed);
                var body = await read(0, (int)length, ct);
                Assert.Equal(new byte[] { initial[0], initial[1], initial[2], 0x44, 0x55, 0x66 }, body);
                return new(prior.File, 3);
            });
        await session.AppendAsync(new byte[] { 0x11, 0x22 });
        Assert.Equal(10, session.Length);
        await session.SetLengthAsync(3);
        await session.AppendAsync(new byte[] { 0x44, 0x55 });
        await session.AppendAsync(new byte[] { 0x66 });
        Assert.Equal(6, session.Length);
        Assert.Equal(new V8PinnedReadScope(prior.File, 3), await session.FsyncAsync());
    }

    [Fact]
    public async Task DifferentialFreezeReadsOnlyDirtyAndShrunkRegrownOrdinals()
    {
        using var login = new CancellationTokenSource();
        var prior = new V8PinnedReadScope(Prior().File, 4);
        const int original = 20 * Page + 19, retained = 18 * Page + 7, grown = 20 * Page + 37;
        var readPages = new HashSet<long>();
        int calls = 0;
        await using var session = new V8FuseRandomWriteSession(new(prior.File, 5), prior, original,
            (offset, destination, ct) =>
            {
                ct.ThrowIfCancellationRequested();
                readPages.Add(offset / Page);
                for (int i = 0; i < destination.Length; i++) destination.Span[i] = unchecked((byte)((offset + i) * 53 + 11));
                return ValueTask.FromResult(destination.Length);
            }, () => { }, publish: null, login: login.Token,
            publishDifferential: async (length, changed, read, ct) =>
            {
                calls++;
                Assert.Equal(grown, length);
                Assert.Equal(new[] { 2, 18, 19, 20 }, changed);
                foreach (int ordinal in changed)
                {
                    int n = Math.Min(Page, grown - ordinal * Page);
                    byte[] body = await read(ordinal, n, ct);
                    try
                    {
                        byte[] expected = new byte[n];
                        for (int i = 0; i < n && ordinal * Page + i < retained; i++)
                            expected[i] = unchecked((byte)(((long)ordinal * Page + i) * 53 + 11));
                        if (ordinal == 2) expected[11] = 0x7a;
                        Assert.Equal(expected, body);
                    }
                    finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(body); }
                }
                return new(prior.File, 5);
            });
        await session.WriteAsync(new byte[] { 0x7a }, 2 * Page + 11);
        await session.SetLengthAsync(retained);
        await session.SetLengthAsync(grown);
        Assert.Equal(Page, session.RetainedDirtyBytes);
        Assert.Equal(0, calls);
        Assert.Equal(new V8PinnedReadScope(prior.File, 5), await session.FsyncAsync());
        Assert.Equal(1, calls);
        Assert.Equal(0, session.RetainedDirtyBytes);
        Assert.Equal(new long[] { 2, 18 }, readPages.Order());
    }

    [Fact]
    public async Task AuthenticatedIdenticalPagesDoNotPublishAndMixedEditsKeepOnlyChangedOrdinal()
    {
        using var login = new CancellationTokenSource();
        var prior = Prior();
        byte[] original = Baseline(2 * Page + 19);
        int confirmed = 0, publications = 0;
        await using var session = new V8FuseRandomWriteSession(new(prior.File, 3), prior, original.Length,
            (offset, destination, ct) =>
            {
                ct.ThrowIfCancellationRequested();
                original.AsMemory((int)offset, destination.Length).CopyTo(destination);
                return ValueTask.FromResult(destination.Length);
            }, () => { }, publish: null, login: login.Token, publishDifferential: async (length, changed, read, ct) =>
            {
                publications++;
                Assert.Equal(original.LongLength, length);
                Assert.Equal(new[] { 1 }, changed);
                byte[] body = await read(1, Page, ct);
                byte[] expected = original.AsSpan(Page, Page).ToArray();
                expected[7] ^= 0xff;
                Assert.Equal(expected, body);
                return new(prior.File, 3);
            }, confirmUnchangedBaseline: _ => { confirmed++; return Task.CompletedTask; });
        await session.WriteAsync(original.AsMemory(0, Page), 0);
        await session.WriteAsync(original.AsMemory(Page * 2, 19), Page * 2L);
        Assert.Equal(prior, await session.FsyncAsync());
        Assert.Equal(1, confirmed);
        Assert.Equal(0, publications);
        Assert.Equal(0, session.RetainedDirtyBytes);
        await session.WriteAsync(original.AsMemory(0, Page), 0);
        await session.WriteAsync(new byte[] { (byte)(original[Page+7] ^ 0xff) }, Page + 7);
        Assert.Equal(new V8PinnedReadScope(prior.File, 3), await session.FsyncAsync());
        Assert.Equal(1, confirmed);
        Assert.Equal(1, publications);
    }

    [Fact]
    public async Task RestoredLengthAfterTruncationCannotElideDiscardedBaselineBytes()
    {
        using var login = new CancellationTokenSource();
        var prior = Prior();
        byte[] original = Enumerable.Repeat((byte)0x6e, Page + 1).ToArray();
        await using var session = new V8FuseRandomWriteSession(new(prior.File, 3), prior, original.Length,
            (offset, destination, ct) =>
            {
                original.AsMemory((int)offset, destination.Length).CopyTo(destination);
                return ValueTask.FromResult(destination.Length);
            }, () => { }, publish: null, login: login.Token,
            publishDifferential: async (length, changed, read, ct) =>
            {
                Assert.Equal(original.LongLength, length);
                Assert.Equal(new[] { 0, 1 }, changed);
                var first = await read(0, Page, ct);
                Assert.Equal(0x6e, first[0]);
                Assert.All(first.Skip(1), value => Assert.Equal(0, value));
                Assert.Equal(new byte[1], await read(1, 1, ct));
                return new(prior.File, 3);
            }, confirmUnchangedBaseline: _ => throw new InvalidOperationException("Truncated bytes cannot be skipped."));
        await session.SetLengthAsync(1);
        await session.SetLengthAsync(original.Length);
        await session.WriteAsync(new byte[] { original[0] }, 0);
        Assert.Equal(new V8PinnedReadScope(prior.File, 3), await session.FsyncAsync());
    }

    [Fact]
    public async Task IdenticalWriteRejectsStaleAuthorityAndRetainsUnconfirmedDirtyPage()
    {
        using var login = new CancellationTokenSource();
        var prior = Prior();
        byte[] original = Baseline(Page);
        await using var session = new V8FuseRandomWriteSession(new(prior.File, 3), prior, original.Length,
            (offset, destination, ct) =>
            {
                original.AsMemory((int)offset, destination.Length).CopyTo(destination);
                return ValueTask.FromResult(destination.Length);
            }, () => { }, publish: null, login: login.Token,
            publishDifferential: (_, _, _, _) => throw new InvalidOperationException("No publication permitted."),
            confirmUnchangedBaseline: _ => throw new CistaNAS.FileSystem.E2eeConflictException("stale predecessor"));
        await session.WriteAsync(original, 0);
        await Assert.ThrowsAsync<CistaNAS.FileSystem.E2eeConflictException>(() => session.FsyncAsync());
        Assert.Equal(Page, session.RetainedDirtyBytes);
    }

    [Fact]
    public async Task DifferentialChangedOrdinalBoundFailsBeforePublicationAndAllowsSmallerRetry()
    {
        using var login = new CancellationTokenSource();
        var prior = Prior();
        int calls = 0;
        await using var session = new V8FuseRandomWriteSession(new(prior.File, 3), prior, Page,
            (_, _, _) => throw new InvalidOperationException("No unchanged baseline bytes needed."), () => { },
            publish: null, login: login.Token, publishDifferential: async (length, changed, read, ct) =>
            {
                calls++;
                Assert.Equal(2L * Page, length);
                Assert.Equal(new[] { 1 }, changed);
                Assert.All(await read(1, Page, ct), value => Assert.Equal(0, value));
                return new(prior.File, 3);
            });
        await session.SetLengthAsync(20L * Page);
        await Assert.ThrowsAsync<V8FuseWriteLimitException>(() => session.FsyncAsync());
        Assert.Equal(0, calls);
        await session.SetLengthAsync(2L * Page);
        Assert.Equal(new V8PinnedReadScope(prior.File, 3), await session.FsyncAsync());
        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task DirtyPageLimitRejectsWholeRequestAndReleaseNeverPublishes()
    {
        using var login = new CancellationTokenSource();
        var prior = Prior();
        byte[] data = Baseline(6 * Page);
        int reads = 0, calls = 0;
        await using var session = Open(prior, data, login.Token, (_, _, _) =>
        {
            calls++;
            return Task.FromResult(new V8PinnedReadScope(prior.File, 3));
        }, read: () => reads++);
        for (int i = 0; i < V8FuseRandomWriteSession.MaxDirtyPages; i++)
            await session.WriteAsync(new byte[] { 0xa5 }, i * Page);
        int before = reads;
        await Assert.ThrowsAsync<V8FuseWriteLimitException>(() => session.WriteAsync(new byte[] { 77, 88 }, 4 * Page - 1));
        Assert.Equal(before, reads);
        byte[] originalTail = new byte[2];
        Assert.Equal(2, await session.ReadAsync(originalTail, 4 * Page - 1));
        Assert.Equal(data.AsSpan(4 * Page - 1, 2).ToArray(), originalTail);
        await session.DisposeAsync();
        Assert.Equal(0, calls);
        Assert.Equal(0, session.RetainedDirtyBytes);
    }

    [Fact]
    public async Task FailedPublicationCannotReencryptOrMutateFrozenGeneration()
    {
        using var login = new CancellationTokenSource();
        var prior = Prior();
        int calls = 0;
        await using var session = Open(prior, Baseline(64), login.Token, (_, _, _) =>
        {
            calls++;
            return Task.FromException<V8PinnedReadScope>(new IOException("Unconfirmed save."));
        });
        await session.WriteAsync(new byte[] { 8, 9 }, 3);
        await Assert.ThrowsAsync<IOException>(() => session.FsyncAsync());
        await Assert.ThrowsAsync<IOException>(() => session.FsyncAsync());
        Assert.Equal(1, calls);
        Assert.Equal(0, session.RetainedDirtyBytes);
        await Assert.ThrowsAsync<IOException>(() => session.SetLengthAsync(0));
    }

    [Fact]
    public async Task CancellationOfFsyncWaitDoesNotWipeStreamBeforeExplicitPublicationEnds()
    {
        using var login = new CancellationTokenSource();
        using var request = new CancellationTokenSource();
        var prior = Prior();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var allow = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var session = Open(prior, Baseline(2), login.Token, async (body, length, ct) =>
        {
            entered.TrySetResult();
            await allow.Task.WaitAsync(ct);
            byte[] actual = new byte[(int)length];
            await body.ReadExactlyAsync(actual, ct);
            Assert.Equal(new byte[] { 7, 64 }, actual);
            return new(prior.File, 3);
        });
        await session.WriteAsync(new byte[] { 7 }, 0);
        Task<V8PinnedReadScope> first = session.FsyncAsync(request.Token);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        request.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first);
        Assert.Equal(Page, session.RetainedDirtyBytes);
        allow.TrySetResult();
        Assert.Equal(new V8PinnedReadScope(prior.File, 3), await session.FsyncAsync());
        Assert.Equal(0, session.RetainedDirtyBytes);
    }
    [Fact]
    public async Task LogoutClearsUnpublishedPagesAndReleasesBaselineExactlyOnce()
    {
        using var login = new CancellationTokenSource();
        var prior = Prior();
        int calls = 0, releases = 0;
        await using var session = Open(prior, Baseline(64), login.Token, (_, _, _) =>
        {
            calls++;
            return Task.FromResult(new V8PinnedReadScope(prior.File, 3));
        }, () => releases++);
        await session.WriteAsync(new byte[] { 0xaa }, 1);
        Assert.Equal(Page, session.RetainedDirtyBytes);
        login.Cancel();
        Assert.Equal(0, session.RetainedDirtyBytes);
        Assert.Equal(1, releases);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => session.FsyncAsync());
        await session.DisposeAsync();
        Assert.Equal(1, releases);
        Assert.Equal(0, calls);
    }

    [Fact]
    public async Task ReleaseAfterAuthorizedFsyncWaitsForFrozenStreamAndDoesNotCancel()
    {
        using var login = new CancellationTokenSource();
        var prior = Prior();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var allow = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int calls = 0;
        await using var session = Open(prior, Baseline(3), login.Token, async (body, length, ct) =>
        {
            calls++;
            entered.TrySetResult();
            await allow.Task.WaitAsync(ct);
            byte[] actual = new byte[(int)length];
            await body.ReadExactlyAsync(actual, ct);
            Assert.Equal(new byte[] { 11, 78, 117 }, actual);
            return new(prior.File, 3);
        });
        await session.WriteAsync(new byte[] { 78 }, 1);
        var commit = session.FsyncAsync();
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        var close = session.DisposeAsync().AsTask();
        Assert.False(close.IsCompleted);
        allow.TrySetResult();
        Assert.Equal(new V8PinnedReadScope(prior.File, 3), await commit);
        await close.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(1, calls);
        Assert.Equal(0, session.RetainedDirtyBytes);
    }

}
