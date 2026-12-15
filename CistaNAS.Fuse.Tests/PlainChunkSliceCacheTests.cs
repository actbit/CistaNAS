using CistaNAS.FileSystem;

namespace CistaNAS.Fuse.Tests;

public sealed class PlainChunkSliceCacheTests
{
    [Fact]
    public void CachedSmallSlicesDoNotAllocateFullChunks()
    {
        using var cache = new E2eeFileSystem.PlainChunkCache(16 * 1024 * 1024);
        var source = new byte[16 * 1024 * 1024];
        source[4096] = 0x9f;
        var output = new byte[4096];
        Assert.True(cache.TryTakeOwnership("file", 0, source, "AA"));
        Assert.True(cache.TryCopyVerifiedSlice("file", 0, "aa", 4096, output));
        long before = GC.GetAllocatedBytesForCurrentThread();
        int copied = 0;
        for (int i = 0; i < 128; i++)
            if (cache.TryCopyVerifiedSlice("file", 0, "aa", 4096, output)) copied++;
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.Equal(128, copied);
        Assert.Equal(0x9f, output[0]);
        Assert.True(allocated < 1_048_576, $"Unexpected allocation: {allocated} bytes.");
    }

    [Fact]
    public void HashMismatchDoesNotCopyAndEvictionZeroesOwnedStorage()
    {
        using var cache = new E2eeFileSystem.PlainChunkCache(8);
        byte[] original = [11, 12, 13, 14, 15, 16];
        Assert.True(cache.TryTakeOwnership("first", 0, original, "first-digest"));
        byte[] output = [5, 5, 5, 5];
        Assert.False(cache.TryCopyVerifiedSlice("first", 0, "changed-digest", 4, output));
        Assert.Equal(new byte[] { 5, 5, 5, 5 }, output);
        Assert.True(cache.TryCopyVerifiedSlice("first", 0, "first-digest", 4, output));
        Assert.Equal(new byte[] { 15, 16, 0, 0 }, output);
        Assert.True(cache.TryTakeOwnership("second", 0, [1,2,3,4,5,6], "second-digest"));
        Assert.All(original, b => Assert.Equal(0, b));
        Assert.False(cache.TryCopyVerifiedSlice("first", 0, "first-digest", 0, output));
    }

    [Fact]
    public async Task ReadsDuringEvictionNeverObservePartiallyWipedBytes()
    {
        using var cache = new E2eeFileSystem.PlainChunkCache(1_048_576);
        var initial = Enumerable.Repeat((byte)0x83, 1_048_576).ToArray();
        Assert.True(cache.TryTakeOwnership("first", 0, initial, "hash-a"));
        var readers = Enumerable.Range(0, 6).Select(_ => Task.Run(() =>
        {
            byte[] sample = new byte[4096];
            for (int i = 0; i < 256; i++)
                if (cache.TryCopyVerifiedSlice("first", 0, "hash-a", 1024, sample))
                    Assert.All(sample, b => Assert.Equal(0x83, b));
        })).ToArray();
        var replacement = Enumerable.Repeat((byte)0x11, 1_048_576).ToArray();
        Assert.True(cache.TryTakeOwnership("second", 0, replacement, "hash-b"));
        await Task.WhenAll(readers);
        Assert.All(initial.AsSpan(0, 64).ToArray(), b => Assert.Equal(0, b));
    }
}
