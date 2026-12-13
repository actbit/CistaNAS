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
}
