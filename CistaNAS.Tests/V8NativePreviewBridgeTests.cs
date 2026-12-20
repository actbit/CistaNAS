using System.Runtime.InteropServices;
using System.Security.Cryptography;
using CistaNAS.Client.Services;
using CistaNAS.Mobile.Core.Services;
using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V8;
using LibVLCSharp.Shared;

namespace CistaNAS.Tests;

public sealed class V8NativePreviewBridgeTests
{
    [Fact]
    public async Task DesktopManagedMediaCallbackSupportsShortReadsAndEofAndReadExactly()
    {
        using var f = new Fixture();
        using var login = new CancellationTokenSource();
        using var source = RemoteFilePreviewService.OpenPinnedV8Preview(f.Open(login.Token));
        using var media = new StreamMediaInput(source);
        Assert.True(media.Open(out ulong length));
        Assert.Equal((ulong)f.Plain.Length, length);

        const int originalDesktopRange = 512 * 1024;
        IntPtr buffer = Marshal.AllocHGlobal(originalDesktopRange);
        try
        {
            Assert.Equal(V8PinnedFileReader.MaxReadBytes, media.Read(buffer, originalDesktopRange));
            Assert.Equal(117, media.Read(buffer, originalDesktopRange));
            Assert.Equal(0, media.Read(buffer, originalDesktopRange));
            Assert.True(media.Seek((ulong)f.ChunkSize - 17));
            Assert.Equal(134, media.Read(buffer, originalDesktopRange));
            byte[] tail = new byte[134];
            Marshal.Copy(buffer, tail, 0, tail.Length);
            Assert.Equal(f.Plain.AsSpan(f.ChunkSize - 17).ToArray(), tail);
        }
        finally
        {
            Marshal.Copy(new byte[originalDesktopRange], 0, buffer, originalDesktopRange);
            Marshal.FreeHGlobal(buffer);
        }

        source.Seek(0, SeekOrigin.Begin);
        byte[] all = new byte[f.Plain.Length];
        await source.ReadExactlyAsync(all);
        Assert.Equal(SHA256.HashData(f.Plain), SHA256.HashData(all));

        f.Requested.Clear();
        for (int i = 0; i < 2; i++)
        {
            source.Seek(24, SeekOrigin.Begin);
            Assert.Equal(17, await source.ReadAsync(new byte[17]));
        }
        Assert.Equal(new[] { 0, 0 }, f.Requested); // No plaintext or ciphertext read-ahead cache.
    }

    [Fact]
    public async Task AndroidOffsetReadsAreExactWithinIts64KiBCap()
    {
        using var f = new Fixture();
        using var login = new CancellationTokenSource();
        using var source = new V8ReadOnlyFileContent("fixture.mp4", f.Open(login.Token));
        Assert.Equal(f.Plain.Length, source.Length);
        byte[] result = new byte[f.Plain.Length];
        Assert.Equal(ReadOnlyFileContent.MaxReadBytes, await source.ReadAsync(0, result));
        Assert.Equal(117, await source.ReadAsync(f.ChunkSize, result.AsMemory(f.ChunkSize)));
        Assert.Equal(SHA256.HashData(f.Plain), SHA256.HashData(result));
        Assert.Equal(0, await source.ReadAsync(source.Length, new byte[10]));
        byte[] crossing = new byte[54];
        Assert.Equal(54, await source.ReadAsync(f.ChunkSize - 8, crossing));
        Assert.Equal(f.Plain.AsSpan(f.ChunkSize - 8, 54).ToArray(), crossing);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CrossBoundaryWrongGenerationLeavesNativeDestinationAndCursorUntouched(bool android)
    {
        using var f = new Fixture();
        using var login = new CancellationTokenSource();
        var reader = f.Open(login.Token, (r, _) => r.Ordinal == 0 ? r : r with
        {
            Scope = r.Scope with { ContentGeneration = r.Scope.ContentGeneration - 1 },
        });
        byte[] output = Enumerable.Repeat((byte)0x5A, 84).ToArray();
        if (android)
        {
            using var content = new V8ReadOnlyFileContent("fixture.mp4", reader);
            await Assert.ThrowsAsync<InvalidDataException>(() => content.ReadAsync(f.ChunkSize - 42, output).AsTask());
        }
        else
        {
            using var stream = RemoteFilePreviewService.OpenPinnedV8Preview(reader);
            stream.Seek(f.ChunkSize - 42, SeekOrigin.Begin);
            await Assert.ThrowsAsync<InvalidDataException>(() => stream.ReadAsync(output).AsTask());
            Assert.Equal(f.ChunkSize - 42, stream.Position);
        }
        Assert.Equal(new[] { 0, 1 }, f.Requested);
        Assert.All(output, b => Assert.Equal(0x5A, b));
        Assert.True(reader.Cancellation.IsCancellationRequested);
    }

    [Fact]
    public async Task SupersedingDesktopSeekDoesNotPublishOldReadAndKeepsNewCursor()
    {
        using var f = new Fixture();
        using var login = new CancellationTokenSource();
        var pause = new Gate();
        using var stream = RemoteFilePreviewService.OpenPinnedV8Preview(f.Open(login.Token, before: pause.Before));
        stream.Position = f.ChunkSize - 30;
        byte[] destination = Enumerable.Repeat((byte)0x7B, 60).ToArray();
        Task<int> pending = stream.ReadAsync(destination).AsTask();
        try
        {
            await pause.Entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(100, stream.Seek(100, SeekOrigin.Begin));
            await pause.Canceled.Task.WaitAsync(TimeSpan.FromSeconds(5));
        }
        finally { pause.Release.TrySetResult(); }
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);
        Assert.All(destination, b => Assert.Equal(0x7B, b));
        Assert.Equal(100, stream.Position);
        Assert.Equal(destination.Length, await stream.ReadAsync(destination));
        Assert.Equal(f.Plain.AsSpan(100, destination.Length).ToArray(), destination);
    }

    [Fact]
    public async Task DesktopCommitWaitsForSeekCheckEvenAfterUnderlyingReadHasSucceeded()
    {
        using var f = new Fixture();
        using var login = new CancellationTokenSource();
        using var reader = f.Open(login.Token);
        var verified = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var stream = new RemoteFilePreviewService.PreviewRangeStream(reader.Length, async (buffer, offset, ct) =>
        {
            int count = await reader.ReadAsync(offset, buffer, ct);
            verified.TrySetResult();
            await release.Task; // Delay return after verified plaintext reached the bridge-private buffer.
            return count;
        }, reader.Dispose, reader.Cancellation, maxReadBytes: V8PinnedFileReader.MaxReadBytes, stageUntilCurrent: true);
        byte[] destination = Enumerable.Repeat((byte)0xAE, 55).ToArray();
        Task<int> response = stream.ReadAsync(destination).AsTask();
        try
        {
            await verified.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.All(destination, b => Assert.Equal(0xAE, b));
            stream.Position = 120;
        }
        finally { release.TrySetResult(); }
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => response);
        Assert.Equal(120, stream.Position);
        Assert.All(destination, b => Assert.Equal(0xAE, b));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AndroidLogoutOrCloseDuringSecondChunkCancelsAndReleasesReader(bool logout)
    {
        using var f = new Fixture();
        using var login = new CancellationTokenSource();
        var pause = new Gate();
        using var reader = f.Open(login.Token, before: pause.Before);
        using var content = new V8ReadOnlyFileContent("fixture.mp4", reader);
        byte[] output = Enumerable.Repeat((byte)0xB5, 80).ToArray();
        Task<int> pending = content.ReadAsync(f.ChunkSize - 40, output).AsTask();
        try
        {
            await pause.Entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            if (logout) login.Cancel(); else content.Dispose();
            Assert.True(reader.Cancellation.IsCancellationRequested); // Immediate, even while fetch is blocked.
            await pause.Canceled.Task.WaitAsync(TimeSpan.FromSeconds(5));
        }
        finally { pause.Release.TrySetResult(); }
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);
        Assert.All(output, b => Assert.Equal(0xB5, b));
    }

    private sealed class Gate
    {
        public readonly TaskCompletionSource Entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public readonly TaskCompletionSource Canceled = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public readonly TaskCompletionSource Release = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public async Task Before(V8PinnedChunkRequest r, CancellationToken ct)
        {
            if (r.Ordinal != 1) return;
            using var registration = ct.Register(() => Canceled.TrySetResult());
            Entered.TrySetResult();
            await Release.Task;
        }
    }

    private sealed class Fixture : IDisposable
    {
        private readonly byte[] _groupKey = RandomNumberGenerator.GetBytes(32);
        public int ChunkSize => V8PinnedFileReader.MaxReadBytes;
        public byte[] Plain { get; }
        private readonly byte[][] _body;
        private readonly V8AuthenticatedFileReadDescriptor _descriptor;
        public List<int> Requested { get; } = [];

        public Fixture()
        {
            Plain = Enumerable.Range(0, ChunkSize + 117).Select(i => (byte)((i * 79 + i / 65536 + 9) % 256)).ToArray();
            var dek = RandomNumberGenerator.GetBytes(32);
            try
            {
                byte[] salt = E2eeCrypto.GenerateFileSalt();
                var scope = new V8PinnedReadScope(new(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 2), 13);
                _body = [E2eeCrypto.EncryptChunk(Plain[..ChunkSize], dek, 0, salt, true, 3, "chacha20-poly1305"),
                    E2eeCrypto.EncryptChunk(Plain[ChunkSize..], dek, 1, salt, false, 4, "chacha20-poly1305")];
                V8PinnedChunkMetadata[] chunks =
                [
                    new(0, 3, Convert.ToHexString(SHA256.HashData(_body[0]))),
                    new(1, 4, Convert.ToHexString(SHA256.HashData(_body[1]))),
                ];
                _descriptor = new(scope, V8FileDekRecords.Wrap(dek, _groupKey, scope.File), Plain.Length, ChunkSize,
                    Convert.ToHexString(salt), chunks);
            }
            finally { CryptographicOperations.ZeroMemory(dek); }
        }

        public V8PinnedFileReader Open(CancellationToken lifetime,
            Func<V8PinnedChunkRequest, Memory<byte>, V8PinnedChunkRequest>? receipt = null,
            Func<V8PinnedChunkRequest, CancellationToken, Task>? before = null) =>
            V8PinnedFileReader.Open(_descriptor.Scope, _descriptor, _groupKey, async (r, buffer, ct) =>
            {
                Requested.Add(r.Ordinal);
                if (before is not null) await before(r, ct);
                _body[r.Ordinal].AsMemory().CopyTo(buffer);
                return new(receipt?.Invoke(r, buffer) ?? r, buffer.Length);
            }, lifetime);

        public void Dispose() => CryptographicOperations.ZeroMemory(_groupKey);
    }
}
