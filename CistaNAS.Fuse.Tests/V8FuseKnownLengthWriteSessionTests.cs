using System.Threading.Channels;
using CistaNAS.FileSystem.Fuse;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Fuse.Tests;

public sealed class V8FuseKnownLengthWriteSessionTests
{
    private static V8PinnedReadScope Target() =>
        new(new V8FileDekContext(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1), 2);

    [Fact]
    public async Task ReleaseCancelsUnsealedBackpressureAndWaitsForWorker()
    {
        using var login = new CancellationTokenSource();
        var target = Target();
        var consumerStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var consumerStopped = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int published = 0;
        await using var handle = new V8FuseKnownLengthWriteSession(target, async (input, length, stop) =>
        {
            Assert.Equal(2L, length);
            consumerStarted.TrySetResult();
            try
            {
                // A normal slow destination is temporarily not reading the body.
                await Task.Delay(Timeout.InfiniteTimeSpan, stop);
                Interlocked.Increment(ref published);
                return target;
            }
            finally { consumerStopped.TrySetResult(); }
        }, login.Token);

        try
        {
            await handle.DeclareLengthAsync(2, login.Token);
            await consumerStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
            await handle.WriteAsync(new byte[] { 4 }, 0, login.Token);
            Task waitingWrite = handle.WriteAsync(new byte[] { 5 }, 1, login.Token);
            Assert.False(waitingWrite.IsCompleted);
            Task close = handle.DisposeAsync().AsTask();
            Task secondClose = handle.DisposeAsync().AsTask();
            await Task.WhenAll(close, secondClose).WaitAsync(TimeSpan.FromSeconds(5));
            await consumerStopped.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Exception? failure = await Record.ExceptionAsync(() => waitingWrite);
            Assert.True(failure is OperationCanceledException or ChannelClosedException);
            Assert.Equal(0, Volatile.Read(ref published));
        }
        finally { login.Cancel(); }
    }

    [Fact]
    public async Task ReleaseAfterExplicitFsyncWaitsForTheAuthorizedResult()
    {
        using var login = new CancellationTokenSource();
        var target = Target();
        var sawAuthorizedEof = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var confirm = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int published = 0;
        await using var handle = new V8FuseKnownLengthWriteSession(target, async (input, length, stop) =>
        {
            Assert.Equal(3L, length);
            byte[] received = new byte[3];
            await input.ReadExactlyAsync(received, stop);
            Assert.Equal(new byte[] { 3, 1, 4 }, received);
            Assert.Equal(0, await input.ReadAsync(new byte[1], stop));
            sawAuthorizedEof.TrySetResult();
            await confirm.Task.WaitAsync(stop);
            Interlocked.Increment(ref published);
            return target;
        }, login.Token);

        try
        {
            await handle.DeclareLengthAsync(3, login.Token);
            await handle.WriteAsync(new byte[] { 3, 1, 4 }, 0, login.Token);
            Assert.False(sawAuthorizedEof.Task.IsCompleted);
            Task<V8PinnedReadScope> fsync = handle.FsyncAsync(login.Token);
            await sawAuthorizedEof.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Task close = handle.DisposeAsync().AsTask();
            Assert.False(close.IsCompleted);
            Assert.Equal(0, Volatile.Read(ref published));
            confirm.TrySetResult();
            Assert.Equal(target, await fsync.WaitAsync(TimeSpan.FromSeconds(5)));
            await close.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(1, Volatile.Read(ref published));
        }
        finally
        {
            confirm.TrySetResult();
            login.Cancel();
        }
    }
}
