using CistaNAS.FileSystem.Fuse;

namespace CistaNAS.Fuse.Tests;

public sealed class V8LinuxMountLifecycleTests
{
    [Fact]
    public async Task NativeExitStopsManagedUseWithoutCancellingLogin()
    {
        using var login = new CancellationTokenSource();
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(login.Token);
        var worker = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var exited = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task observe = V8LinuxPackagedReadOnlySession.ObserveMountedAsync(worker.Task, async ct =>
        {
            entered.TrySetResult();
            try { await Task.Delay(Timeout.InfiniteTimeSpan, ct); }
            finally { exited.TrySetResult(); }
        }, lifetime);

        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        worker.SetResult(0);
        await Assert.ThrowsAsync<IOException>(() => observe.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.True(exited.Task.IsCompletedSuccessfully);
        Assert.True(lifetime.IsCancellationRequested);
        Assert.False(login.IsCancellationRequested);
    }

    [Fact]
    public async Task EndedWorkerDoesNotEnterApplicationUse()
    {
        using var lifetime = new CancellationTokenSource();
        bool entered = false;
        await Assert.ThrowsAsync<IOException>(() => V8LinuxPackagedReadOnlySession.ObserveMountedAsync(
            Task.FromResult(0), _ => { entered = true; return Task.CompletedTask; }, lifetime));
        Assert.False(entered);
    }

    [Fact]
    public async Task NormalApplicationCompletionReturnsWithoutCancellingLoginOrWaitingForWorker()
    {
        using var login = new CancellationTokenSource();
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(login.Token);
        var worker = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        await V8LinuxPackagedReadOnlySession.ObserveMountedAsync(worker.Task, _ => Task.CompletedTask, lifetime)
            .WaitAsync(TimeSpan.FromSeconds(5));
        Assert.False(worker.Task.IsCompleted);
        Assert.False(lifetime.IsCancellationRequested);
        Assert.False(login.IsCancellationRequested);
        worker.SetResult(0);
    }

    [Fact]
    public async Task CallerCancellationStillCancelsApplicationUse()
    {
        using var lifetime = new CancellationTokenSource();
        var worker = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task observe = V8LinuxPackagedReadOnlySession.ObserveMountedAsync(worker.Task, async ct =>
        {
            entered.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, ct);
        }, lifetime);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        lifetime.Cancel();
        worker.SetResult(0);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => observe.WaitAsync(TimeSpan.FromSeconds(5)));
    }
}
