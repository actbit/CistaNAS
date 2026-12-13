using CistaNAS.Shared.Crypto;

namespace CistaNAS.Tests;

public sealed class TransferMemoryBudgetTests
{
    [Fact]
    public async Task WaitingReservationDoesNotHoldPartialBudget()
    {
        var budget = new TransferMemoryBudget(3);
        using var active = await budget.ReserveAsync(2, default);
        using var stop = new CancellationTokenSource();
        var waiting = budget.ReserveAsync(3, stop.Token);
        Assert.False(waiting.IsCompleted);
        using var small = await budget.ReserveAsync(1, default).WaitAsync(TimeSpan.FromSeconds(2));
        stop.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiting);
        small.Dispose();
        small.Dispose();
        var next = budget.ReserveAsync(3, default);
        Assert.False(next.IsCompleted);
        active.Dispose();
        using var all = await next.WaitAsync(TimeSpan.FromSeconds(2));
    }
}
