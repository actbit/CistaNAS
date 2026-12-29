using System.Security.Cryptography;
using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Tests;

public sealed class V8PinnedFileReaderTests
{
    [Fact]
    public async Task TwoChunkSeekAndFullReadMatchDigest()
    {
        using var f = new Fixture(64 * 1024);
        using var login = new CancellationTokenSource();
        List<V8PinnedChunkRequest> requests = [];
        using var reader = f.Open((r, m, _) => { requests.Add(r); return f.Fetch(r, m); }, login.Token);

        byte[] window = new byte[42];
        Assert.Equal(42, await reader.ReadAsync(f.ChunkSize + 17, window));
        Assert.Equal(f.Plain.AsSpan(f.ChunkSize + 17, 42).ToArray(), window);
        Assert.Equal(1, Assert.Single(requests).Ordinal); // No chunk-zero round trip on far seek.
        requests.Clear();
        Assert.Equal(42, await reader.ReadAsync(f.ChunkSize - 20, window));
        Assert.Equal(f.Plain.AsSpan(f.ChunkSize - 20, 42).ToArray(), window);
        Assert.Equal(new[] { 0, 1 }, requests.Select(r => r.Ordinal).ToArray());

        byte[] output = new byte[f.Plain.Length];
        Assert.Equal(V8PinnedFileReader.MaxReadBytes, await reader.ReadAsync(0, output));
        Assert.Equal(117, await reader.ReadAsync(f.ChunkSize, output.AsMemory(f.ChunkSize)));
        Assert.Equal(SHA256.HashData(f.Plain), SHA256.HashData(output));
        Assert.Equal(0, await reader.ReadAsync(long.MaxValue, new byte[3]));
        Assert.All(requests, r =>
        {
            Assert.Equal(f.Scope, r.Scope);
            Assert.Equal(f.Chunks[r.Ordinal].Revision, r.Revision);
            Assert.Equal(f.Bodies[r.Ordinal].Length, r.BodyLength);
        });
    }

    [Fact]
    public async Task SaveComparisonAuthenticatesOneExactChunkWithoutPublicReadOrCacheExpansion()
    {
        using var f = new Fixture(1024 * 1024);
        using var login = new CancellationTokenSource();
        List<V8PinnedChunkRequest> requests = [];
        using var reader = f.Open((r, m, _) => { requests.Add(r); return f.Fetch(r, m); }, login.Token);
        byte[] exact = f.Plain.AsSpan(0, f.ChunkSize).ToArray();
        Assert.True(await reader.MatchesVerifiedChunkAsync(0, exact, login.Token));
        Assert.Equal(0, Assert.Single(requests).Ordinal);
        exact[17] ^= 0x80;
        Assert.False(await reader.MatchesVerifiedChunkAsync(0, exact, login.Token));
        Assert.Equal(2, requests.Count);
        Assert.Equal(0, reader.RetainedAuthenticatedCacheBytes);
        await Assert.ThrowsAsync<ArgumentException>(() => reader.MatchesVerifiedChunkAsync(0, exact.AsMemory(1), login.Token).AsTask());
        Assert.Equal(2, requests.Count);
        Assert.Equal(V8PinnedFileReader.MaxReadBytes, await reader.ReadAsync(0, exact, login.Token));
        Assert.Equal(3, requests.Count);

        using var damaged = f.Open((r, target, _) =>
        {
            f.Bodies[r.Ordinal].AsMemory().CopyTo(target);
            target.Span[^1] ^= 1;
            return ValueTask.FromResult(new V8PinnedChunkReceipt(r, target.Length));
        }, login.Token);
        await Assert.ThrowsAsync<InvalidDataException>(() =>
            damaged.MatchesVerifiedChunkAsync(0, f.Plain.AsMemory(0, f.ChunkSize), login.Token).AsTask());
        login.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            reader.MatchesVerifiedChunkAsync(0, f.Plain.AsMemory(0, f.ChunkSize), login.Token).AsTask());
    }

    [Fact]
    public async Task WriterBaselineReadsEachAlignedChunkOnceWithoutWideningPublicReadOrCaching()
    {
        using var f = new Fixture(1024 * 1024);
        using var login = new CancellationTokenSource();
        List<V8PinnedChunkRequest> requests = [];
        using var reader = f.Open((r, m, _) => { requests.Add(r); return f.Fetch(r, m); }, login.Token);
        byte[] output = new byte[f.Plain.Length];
        Assert.Equal(f.ChunkSize, await reader.ReadWriterBaselineAsync(0, output, login.Token));
        Assert.Equal(0, Assert.Single(requests).Ordinal);
        Assert.Equal(117, await reader.ReadWriterBaselineAsync(f.ChunkSize, output.AsMemory(f.ChunkSize), login.Token));
        Assert.Equal(new[] { 0, 1 }, requests.Select(r => r.Ordinal).ToArray());
        Assert.Equal(f.Plain, output);
        byte[] boundary = Enumerable.Repeat((byte)0xA5, 100).ToArray();
        Assert.Equal(17, await reader.ReadWriterBaselineAsync(f.ChunkSize - 17, boundary, login.Token));
        Assert.Equal(f.Plain.AsSpan(f.ChunkSize - 17, 17).ToArray(), boundary[..17]);
        Assert.All(boundary[17..], b => Assert.Equal(0xA5, b));
        Assert.Equal(0, requests[^1].Ordinal);
        Assert.Equal(0, reader.RetainedAuthenticatedCacheBytes);
        Assert.Equal(V8PinnedFileReader.MaxReadBytes, await reader.ReadAsync(0, output, login.Token));
        Assert.Equal(0, await reader.ReadWriterBaselineAsync(long.MaxValue, output, login.Token));
        Assert.All(requests, r => Assert.Equal(f.Scope, r.Scope));
    }

    [Theory]
    [InlineData("generation")]
    [InlineData("revision")]
    [InlineData("length")]
    [InlineData("ciphertext")]
    public async Task WriterBaselineRejectsUntrustedPageWithoutChangingDestination(string wrong)
    {
        using var f = new Fixture(1024 * 1024);
        using var login = new CancellationTokenSource();
        using var reader = f.Open((r, target, _) =>
        {
            f.Bodies[r.Ordinal].AsMemory().CopyTo(target);
            if (wrong == "ciphertext") target.Span[^1] ^= 1;
            var received = wrong switch
            {
                "generation" => r with { Scope = r.Scope with { ContentGeneration = r.Scope.ContentGeneration - 1 } },
                "revision" => r with { Revision = r.Revision + 1 },
                _ => r,
            };
            return ValueTask.FromResult(new V8PinnedChunkReceipt(received, wrong == "length" ? target.Length - 1 : target.Length));
        }, login.Token);
        byte[] destination = Enumerable.Repeat((byte)0xA5, f.ChunkSize).ToArray();
        await Assert.ThrowsAsync<InvalidDataException>(() => reader.ReadWriterBaselineAsync(0, destination, login.Token).AsTask());
        Assert.All(destination, b => Assert.Equal(0xA5, b));
        Assert.Equal(0, reader.RetainedAuthenticatedCacheBytes);
    }

    [Fact]
    public async Task WriterBaselineLogoutDuringFetchLeavesWholePageUntouched()
    {
        using var f = new Fixture(1024 * 1024);
        using var login = new CancellationTokenSource();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var reader = f.Open(async (r, target, _) =>
        {
            entered.TrySetResult();
            await release.Task;
            return await f.Fetch(r, target);
        }, login.Token);
        byte[] destination = Enumerable.Repeat((byte)0xA5, f.ChunkSize).ToArray();
        var reading = reader.ReadWriterBaselineAsync(0, destination, login.Token).AsTask();
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        login.Cancel();
        release.TrySetResult();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => reading);
        Assert.All(destination, b => Assert.Equal(0xA5, b));
        Assert.Equal(0, reader.RetainedAuthenticatedCacheBytes);
    }

    [Theory]
    [InlineData("generation")]
    [InlineData("file")]
    [InlineData("ordinal")]
    [InlineData("revision")]
    [InlineData("length")]
    [InlineData("old-body")]
    public async Task SecondChunkMismatchNeverPublishesFirstChunk(string wrong)
    {
        using var f = new Fixture();
        using var login = new CancellationTokenSource();
        byte[] old = f.Encode(new byte[117], 1, f.Chunks[1].Revision);
        using var reader = f.Open((r, target, _) =>
        {
            if (r.Ordinal == 0) return f.Fetch(r, target);
            (wrong == "old-body" ? old : f.Bodies[1]).AsMemory().CopyTo(target);
            var received = wrong switch
            {
                "generation" => r with { Scope = r.Scope with { ContentGeneration = r.Scope.ContentGeneration - 1 } },
                "file" => r with { Scope = r.Scope with { File = r.Scope.File with { FileId = Guid.NewGuid() } } },
                "ordinal" => r with { Ordinal = 0 },
                "revision" => r with { Revision = r.Revision - 1 },
                _ => r,
            };
            return ValueTask.FromResult(new V8PinnedChunkReceipt(received,
                wrong == "length" ? target.Length - 1 : target.Length));
        }, login.Token);

        byte[] output = Enumerable.Repeat((byte)0x5A, 96).ToArray();
        await Assert.ThrowsAsync<InvalidDataException>(() => reader.ReadAsync(f.ChunkSize - 48, output).AsTask());
        Assert.All(output, b => Assert.Equal(0x5A, b));
    }

    [Fact]
    public async Task ManifestDigestAloneIsInsufficient()
    {
        using var f = new Fixture();
        using var login = new CancellationTokenSource();
        byte[] damaged = f.Bodies[0].ToArray();
        damaged[^1] ^= 1;
        var descriptor = f.Descriptor with
        {
            Chunks = [f.Chunks[0] with { CiphertextSha256 = Convert.ToHexString(SHA256.HashData(damaged)) }, f.Chunks[1]],
        };
        using var reader = V8PinnedFileReader.Open(f.Scope, descriptor, f.GroupKey, (r, target, _) =>
        {
            damaged.AsMemory().CopyTo(target);
            return ValueTask.FromResult(new V8PinnedChunkReceipt(r, target.Length));
        }, login.Token);
        byte[] output = Enumerable.Repeat((byte)0xA5, 16).ToArray();
        await Assert.ThrowsAnyAsync<CryptographicException>(() => reader.ReadAsync(0, output).AsTask());
        Assert.All(output, b => Assert.Equal(0xA5, b));

        using var wrongSalt = V8PinnedFileReader.Open(f.Scope, f.Descriptor with { FileSaltHex = new string('0', 32) },
            f.GroupKey, (r, m, _) => f.Fetch(r, m), login.Token);
        await Assert.ThrowsAsync<InvalidDataException>(() => wrongSalt.ReadAsync(0, output).AsTask());
        Assert.All(output, b => Assert.Equal(0xA5, b));
    }

    [Fact]
    public async Task OpenRequiresExactScopeAndSnapshotsTrustedManifest()
    {
        using var f = new Fixture();
        using var login = new CancellationTokenSource();
        V8PinnedChunkFetcher fetch = (r, m, _) => f.Fetch(r, m);
        Assert.Throws<InvalidDataException>(() => V8PinnedFileReader.Open(f.Scope with { ContentGeneration = 7 },
            f.Descriptor, f.GroupKey, fetch, login.Token));
        Assert.Throws<InvalidDataException>(() => V8PinnedFileReader.Open(f.Scope with { File = f.Scope.File with { KeyEpoch = 3 } },
            f.Descriptor, f.GroupKey, fetch, login.Token));
        Assert.Throws<ArgumentException>(() => V8PinnedFileReader.Open(f.Scope, f.Descriptor, f.GroupKey, fetch, CancellationToken.None));
        Assert.ThrowsAny<CryptographicException>(() => V8PinnedFileReader.Open(f.Scope, f.Descriptor, new byte[32], fetch, login.Token));
        Assert.Throws<InvalidDataException>(() => V8PinnedFileReader.Open(f.Scope, f.Descriptor with { ChunkSize = 1024 },
            f.GroupKey, fetch, login.Token));
        Assert.Throws<InvalidDataException>(() => V8PinnedFileReader.Open(f.Scope, f.Descriptor with
            { PlaintextLength = (V8PinnedFileReader.MaxManifestChunks + 1L) * f.ChunkSize }, f.GroupKey, fetch, login.Token));
        Assert.Throws<InvalidDataException>(() => V8PinnedFileReader.Open(f.Scope, f.Descriptor with
            { Chunks = [f.Chunks[1], f.Chunks[0]] }, f.GroupKey, fetch, login.Token));

        using var reader = f.Open(fetch, login.Token);
        f.Chunks[1] = f.Chunks[1] with { Revision = 100 };
        byte[] output = new byte[31];
        Assert.Equal(31, await reader.ReadAsync(f.ChunkSize, output));
        Assert.Equal(f.Plain.AsSpan(f.ChunkSize, 31).ToArray(), output);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task LogoutOrDisposeDuringSlowNextChunkCannotExposeStagedBytes(bool logout)
    {
        using var f = new Fixture();
        using var login = new CancellationTokenSource();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var canceled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var reader = f.Open(async (r, m, ct) =>
        {
            if (r.Ordinal == 1)
            {
                using var registration = ct.Register(() => canceled.TrySetResult());
                entered.TrySetResult();
                await release.Task; // A provider finishing after cancellation.
            }
            return await f.Fetch(r, m);
        }, login.Token);
        byte[] output = Enumerable.Repeat((byte)0xB7, 80).ToArray();
        Task<int> pending = reader.ReadAsync(f.ChunkSize - 40, output).AsTask();
        try
        {
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.All(output, b => Assert.Equal(0xB7, b));
            if (logout) login.Cancel(); else reader.Dispose();
            await canceled.Task.WaitAsync(TimeSpan.FromSeconds(5));
        }
        finally { release.TrySetResult(); }
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);
        Assert.All(output, b => Assert.Equal(0xB7, b));
        if (logout)
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => reader.ReadAsync(0, output).AsTask());
        else
            await Assert.ThrowsAsync<ObjectDisposedException>(() => reader.ReadAsync(0, output).AsTask());
    }

    [Fact]
    public async Task ZeroLengthFirstReadAuthenticatesExistingTaggedCiphertextOnce()
    {
        using var sample = new Fixture(empty: true);
        using var login = new CancellationTokenSource();
        int fetched = 0;
        using var reader = sample.Open((r, target, _) =>
        {
            Assert.Equal(0, r.Ordinal);
            Assert.Equal(E2eeCrypto.SaltSize + E2eeCrypto.ChunkOverhead, r.BodyLength);
            fetched++;
            return sample.Fetch(r, target);
        }, login.Token);
        Assert.Equal(0, await reader.ReadAsync(0, Memory<byte>.Empty));
        byte[] unchanged = [61];
        Assert.Equal(0, await reader.ReadAsync(0, unchanged));
        Assert.Equal(new byte[] { 61 }, unchanged);
        Assert.Equal(1, fetched);

        // Pinned digest alone is not an AEAD validation. Here the expected hash
        // describes a damaged test chunk, so the tag check must still fail.
        sample.Bodies[0][^1] ^= 1;
        var damaged = sample.Descriptor with
        {
            Chunks = [new(0, 2, Convert.ToHexString(SHA256.HashData(sample.Bodies[0])))]
        };
        using var invalid = V8PinnedFileReader.Open(sample.Scope, damaged, sample.GroupKey,
            (r, target, _) => sample.Fetch(r, target), login.Token);
        await Assert.ThrowsAnyAsync<CryptographicException>(async () => { _ = await invalid.ReadAsync(0, unchanged); });
        Assert.Equal(new byte[] { 61 }, unchanged);
    }

    [Fact]
    public async Task OneOptInAuthenticatedCacheChunkClearsOnLogout()
    {
        using var fixture = new Fixture();
        using var login = new CancellationTokenSource();
        int fetchCount = 0;
        using var reader = V8PinnedFileReader.Open(fixture.Scope, fixture.Descriptor, fixture.GroupKey,
            (request, target, _) =>
            {
                fetchCount++;
                return fixture.Fetch(request, target);
            }, login.Token, allowAuthenticatedRamCache: true);
        var output = new byte[37];
        Assert.Equal(output.Length, await reader.ReadAsync(10, output));
        Assert.InRange(reader.RetainedAuthenticatedCacheBytes, output.Length, 1024 * 1024);
        Assert.Equal(output.Length, await reader.ReadAsync(10, output));
        Assert.Equal(1, fetchCount);
        login.Cancel();
        Assert.Equal(0, reader.RetainedAuthenticatedCacheBytes);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => reader.ReadAsync(10, output).AsTask());
        Assert.Equal(1, fetchCount);
    }

    [Fact]
    public async Task PlaybackCacheEvictsAcrossOrdinalAndDoesNotExtendFreshness()
    {
        using var fixture = new Fixture(1024 * 1024);
        using var login = new CancellationTokenSource();
        List<int> fetched = [];
        using var reader = V8PinnedFileReader.Open(fixture.Scope, fixture.Descriptor, fixture.GroupKey,
            (request, target, _) =>
            {
                fetched.Add(request.Ordinal);
                return fixture.Fetch(request, target);
            }, login.Token, allowAuthenticatedRamCache: true);
        byte[] output = new byte[37];
        Assert.Equal(37, await reader.ReadAsync(0, output));
        Assert.Equal(37, await reader.ReadAsync(10, output));
        Assert.Equal(new[] { 0 }, fetched);
        Assert.Equal(37, await reader.ReadAsync(fixture.ChunkSize, output));
        Assert.Equal(37, await reader.ReadAsync(0, output));
        Assert.Equal(new[] { 0, 1, 0 }, fetched);
        await Task.Delay(500);
        Assert.Equal(37, await reader.ReadAsync(10, output));
        Assert.Equal(new[] { 0, 1, 0 }, fetched);
        await Task.Delay(1700);
        Assert.Equal(37, await reader.ReadAsync(10, output));
        Assert.Equal(new[] { 0, 1, 0, 0 }, fetched);
        Assert.Equal(fixture.Plain.AsSpan(10, output.Length).ToArray(), output);
    }

    private sealed class Fixture : IDisposable
    {
        private readonly byte[] _salt = E2eeCrypto.GenerateFileSalt();
        private readonly byte[] _dek = RandomNumberGenerator.GetBytes(32);
        public readonly byte[] GroupKey = RandomNumberGenerator.GetBytes(32);
        public V8PinnedReadScope Scope { get; } = new(new(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 2), 9);
        public int ChunkSize { get; }
        public byte[] Plain { get; }
        public byte[][] Bodies { get; }
        public V8PinnedChunkMetadata[] Chunks { get; }
        public V8AuthenticatedFileReadDescriptor Descriptor { get; }

        public Fixture(int chunkSize = 4096, bool empty = false)
        {
            ChunkSize = chunkSize;
            Plain = empty ? [] : Enumerable.Range(0, chunkSize + 117).Select(i => (byte)((i * 131 + i / 256 + 1) % 256)).ToArray();
            Bodies = empty ? [Encode([], 0, 2)] : [Encode(Plain[..chunkSize], 0, 2), Encode(Plain[chunkSize..], 1, 3)];
            Chunks = empty ? [Stamp(0, 2)] : [Stamp(0, 2), Stamp(1, 3)];
            Descriptor = new(Scope, V8FileDekRecords.Wrap(_dek, GroupKey, Scope.File), Plain.Length, chunkSize,
                Convert.ToHexString(_salt), Chunks);
        }

        private V8PinnedChunkMetadata Stamp(int ordinal, int revision)
            => new(ordinal, revision, Convert.ToHexString(SHA256.HashData(Bodies[ordinal])));

        public byte[] Encode(byte[] bytes, int ordinal, int revision)
            => E2eeCrypto.EncryptChunk(bytes, _dek, ordinal, _salt, ordinal == 0, revision, algorithm: "chacha20-poly1305");

        public V8PinnedFileReader Open(V8PinnedChunkFetcher fetch, CancellationToken ct)
            => V8PinnedFileReader.Open(Scope, Descriptor, GroupKey, fetch, ct);

        public ValueTask<V8PinnedChunkReceipt> Fetch(V8PinnedChunkRequest r, Memory<byte> target)
        {
            byte[] body = Bodies[r.Ordinal];
            Assert.Equal(body.Length, target.Length);
            body.AsMemory().CopyTo(target);
            return ValueTask.FromResult(new V8PinnedChunkReceipt(r, body.Length));
        }

        public void Dispose()
        {
            CryptographicOperations.ZeroMemory(_dek);
            CryptographicOperations.ZeroMemory(GroupKey);
        }
    }
}
