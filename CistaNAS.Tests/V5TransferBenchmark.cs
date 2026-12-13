using System.Diagnostics;
using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V5;
using Xunit.Abstractions;

namespace CistaNAS.Tests;

public sealed class V5TransferBenchmark(ITestOutputHelper log)
{
    [Fact, Trait("Category", "Benchmark")]
    public async Task ConcurrentLargeChunkRoundTrips()
    {
        const int size = 16 * 1024 * 1024;
        using var process = Process.GetCurrentProcess();
        var cpu = process.TotalProcessorTime;
        long allocated = GC.GetTotalAllocatedBytes(true);
        var clock = Stopwatch.StartNew();
        using var sharedKey = new CistaNAS.Web.Crypto.V5.V5GroupTransportKey("bench", 1, RandomNumberGenerator.GetBytes(32));
        await Task.WhenAll(Enumerable.Range(0, 2).Select(index => Task.Run(async () =>
        {
            using var slot = await V5TransferBuffer.EnterAsync(default);
            var context = new V5TransportChunkContext("bench", "volume", "file", index, 0, 0, 1, size);
            var data = new byte[size];
            data[^1] = (byte)(index + 1);
            var wire = V5TransportChunkCrypto.Encrypt(context, sharedKey.Key, data);
            var actual = V5TransportChunkCrypto.Decrypt(wire, sharedKey.Key, out _);
            Assert.True(data.AsSpan().SequenceEqual(actual));
        })));
        process.Refresh();
        log.WriteLine($"2 x 16 MiB CCM round trips: elapsed={clock.Elapsed.TotalSeconds:F2}s " +
            $"cpu={(process.TotalProcessorTime - cpu).TotalSeconds:F2}s " +
            $"allocated={(GC.GetTotalAllocatedBytes(true) - allocated) / 1048576d:F1}MiB " +
            $"peakWorkingSet={process.PeakWorkingSet64 / 1048576d:F1}MiB");
    }

    [Fact, Trait("Category", "Benchmark")]
    public async Task RequestedTransferMatrix()
    {
        if (!string.Equals(Environment.GetEnvironmentVariable("CISTANAS_RUN_V5_BENCHMARKS"), "1",
                StringComparison.Ordinal))
        {
            log.WriteLine("SKIPPED: set CISTANAS_RUN_V5_BENCHMARKS=1 to run the 66 MiB stress matrix.");
            return;
        }

        foreach (var (sizeMiB, parallel, repetitions) in new[]
        {
            (4, 1, 1),
            (16, 2, 1),
            (66, 2, 1),
            (66, 2, 5),
            (66, 2, 100),
        })
        {
            await MeasureAsync(sizeMiB * 1024 * 1024, parallel, repetitions);
        }
    }

    private async Task MeasureAsync(int size, int parallel, int repetitions)
    {
        using var process = Process.GetCurrentProcess();
        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();
        long allocated = GC.GetTotalAllocatedBytes(true);
        int gen0 = GC.CollectionCount(0), gen1 = GC.CollectionCount(1), gen2 = GC.CollectionCount(2);
        TimeSpan cpu = process.TotalProcessorTime;
        var clock = Stopwatch.StartNew();
        using var sharedKey = new CistaNAS.Web.Crypto.V5.V5GroupTransportKey(
            "bench", 1, RandomNumberGenerator.GetBytes(32));

        for (int repeat = 0; repeat < repetitions; repeat++)
        {
            await Task.WhenAll(Enumerable.Range(0, parallel).Select(index => Task.Run(() => RoundTripAsync(
                sharedKey, size, index))));
        }

        clock.Stop();
        process.Refresh();
        double totalMiB = (double)size * parallel * repetitions / 1048576d;
        log.WriteLine($"{parallel} x {size / 1048576} MiB x {repetitions}: " +
            $"elapsed={clock.Elapsed.TotalSeconds:F2}s " +
            $"cpu={(process.TotalProcessorTime - cpu).TotalSeconds:F2}s " +
            $"allocated={(GC.GetTotalAllocatedBytes(true) - allocated) / 1048576d:F1}MiB " +
            $"GC={GC.CollectionCount(0) - gen0}/{GC.CollectionCount(1) - gen1}/{GC.CollectionCount(2) - gen2} " +
            $"throughput={(totalMiB / Math.Max(clock.Elapsed.TotalSeconds, 0.001)):F1}MiB/s " +
            $"workingSet={process.WorkingSet64 / 1048576d:F1}MiB " +
            $"peakWorkingSet={process.PeakWorkingSet64 / 1048576d:F1}MiB");
    }

    private static async Task RoundTripAsync(CistaNAS.Web.Crypto.V5.V5GroupTransportKey sharedKey,
        int size, int index)
    {
        using var slot = await V5TransferBuffer.EnterAsync(checked(size * 2 + V5Constants.MaxTransportEnvelopeOverhead),
            CancellationToken.None);
        var context = new V5TransportChunkContext("bench", "volume", "file", index, 0, 0, 1, size);
        byte[] data = new byte[size];
        byte[]? wire = null;
        byte[]? actual = null;
        try
        {
            data[^1] = (byte)(index + 1);
            wire = V5TransportChunkCrypto.Encrypt(context, sharedKey.Key, data);
            actual = V5TransportChunkCrypto.Decrypt(wire, sharedKey.Key, out _);
            Assert.True(data.AsSpan().SequenceEqual(actual));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(data);
            if (wire is not null) CryptographicOperations.ZeroMemory(wire);
            if (actual is not null) CryptographicOperations.ZeroMemory(actual);
        }
    }
}
