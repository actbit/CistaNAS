using System.Security.Cryptography;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Storage;

namespace CistaNAS.Tests;

public sealed class ImmutableStorageTests
{
    [Fact]
    public async Task LocalPublishesOnlyACompleteWinnerAndNeverChangesIt()
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS() && !OperatingSystem.IsWindows())
            return;

        var directory = Directory.CreateTempSubdirectory("cista-immutable-");
        try
        {
            var disabled = new LocalStorageProvider(directory.FullName);
            Assert.False(disabled.SupportsImmutableCreate);
            await Assert.ThrowsAsync<NotSupportedException>(() =>
                disabled.TryCreateImmutableAsync("fixture/asset", new MemoryStream([1])));
            Assert.Empty(directory.GetFileSystemInfos());

            var left = new LocalStorageProvider(directory.FullName, enableImmutableCreate: true);
            var right = new LocalStorageProvider(directory.FullName, enableImmutableCreate: true);
            Assert.True(left.SupportsImmutableCreate);
            byte[] a = RandomNumberGenerator.GetBytes(16 * 1024 * 1024);
            byte[] b = RandomNumberGenerator.GetBytes(a.Length);
            using var first = new MemoryStream(a);
            using var second = new MemoryStream(b);
            var results = await Task.WhenAll(
                Task.Run(() => left.TryCreateImmutableAsync("fixture/asset", first)),
                Task.Run(() => right.TryCreateImmutableAsync("fixture/asset", second)));
            Assert.Single(results, x => x);
            Assert.True(first.CanRead && second.CanRead);
            string path = Path.Combine(directory.FullName, "fixture", "asset");
            byte[] expected = SHA256.HashData(results[0] ? a : b);
            Assert.Equal(a.Length, new FileInfo(path).Length);
            using (var stored = File.OpenRead(path))
                Assert.Equal(expected, await SHA256.HashDataAsync(stored));

            using var loser = new MemoryStream([3]);
            Assert.False(await left.TryCreateImmutableAsync("fixture/asset", loser));
            using (var stored = File.OpenRead(path))
                Assert.Equal(expected, await SHA256.HashDataAsync(stored));
            Assert.Equal(["fixture/asset"], await left.ListAsync(null));
        }
        finally { directory.Delete(recursive: true); }
    }

    [Fact]
    public async Task LocalLongPathImmutablePublicationRetainsTheExactWinner()
    {
        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS()) return;
        var directory = Directory.CreateTempSubdirectory("cista-immutable-long-");
        try
        {
            string key = string.Join('/', Enumerable.Repeat(new string('a', 54), 5)) + "/asset";
            Assert.True(Path.Combine(directory.FullName, key).Length > 260);
            var store = new LocalStorageProvider(directory.FullName, enableImmutableCreate: true);
            byte[] body = RandomNumberGenerator.GetBytes(65537);
            using var first = new MemoryStream(body, writable: false);
            Assert.True(await store.TryCreateImmutableAsync(key, first));
            using var loser = new MemoryStream([1, 2, 3]);
            Assert.False(await store.TryCreateImmutableAsync(key, loser));
            Assert.Equal(SHA256.HashData(body), SHA256.HashData((await store.ReadAsync(key))!));
            Assert.Equal([key], await store.ListAsync(null));
            Console.WriteLine("V8_LOCAL_IMMUTABLE_LONG_PATH_EXACT_WINNER_NO_TEMP");
        }
        finally { directory.Delete(recursive: true); }
    }

    [Fact]
    public async Task LocalCopyFailureCannotPublishEvenPartially()
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS() && !OperatingSystem.IsWindows())
            return;
        var directory = Directory.CreateTempSubdirectory("cista-immutable-fault-");
        try
        {
            var store = new LocalStorageProvider(directory.FullName, enableImmutableCreate: true);
            using var input = new FaultingInput();
            var write = store.TryCreateImmutableAsync("fixture/asset", input);
            try
            {
                await input.CopyStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
                Assert.Null(await store.ReadAsync("fixture/asset"));
                Assert.Single(directory.GetFiles("asset.tmp-*", SearchOption.AllDirectories));
            }
            finally { input.CopyMayFail.TrySetResult(); }
            await Assert.ThrowsAsync<IOException>(() => write);
            Assert.Empty(await store.ListAsync(null));
        }
        finally { directory.Delete(recursive: true); }
    }

    [Fact]
    public async Task NoncanonicalOrUnconditionalS3FailsClosed()
    {
        await using var custom = new S3StorageProvider("unused", "us-east-1", "http://127.0.0.1:1/", null,
            new S3ConditionalRequestOptions(), enableImmutableCreate: true);
        await using var unconditional = new S3StorageProvider("unused", "us-east-1", null, null,
            new S3ConditionalRequestOptions { PutIfNoneMatch = false }, enableImmutableCreate: true);
        using var input = new MemoryStream([1]);
        Assert.False(custom.SupportsImmutableCreate);
        Assert.False(unconditional.SupportsImmutableCreate);
        await Assert.ThrowsAsync<NotSupportedException>(() => custom.TryCreateImmutableAsync("fixture/asset", input));
        await Assert.ThrowsAsync<NotSupportedException>(() => unconditional.TryCreateImmutableAsync("fixture/asset", input));
    }

    private sealed class FaultingInput : MemoryStream
    {
        internal TaskCompletionSource CopyStarted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource CopyMayFail { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public override async Task CopyToAsync(Stream destination, int bufferSize, CancellationToken cancellationToken)
        {
            await destination.WriteAsync(new byte[] { 1, 2, 3 }, cancellationToken);
            CopyStarted.TrySetResult();
            await CopyMayFail.Task.WaitAsync(cancellationToken);
            throw new IOException("Synthetic source failure");
        }
    }
}
