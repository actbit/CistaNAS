using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Tests;

public sealed class V8CompactPinnedWireTests
{
    [Fact]
    public async Task LargeDeclaredManifestRoundTripsAndRequiresIndependentCommitment()
    {
        const int size = 1024 * 1024;
        const long length = 3L * 1024 * 1024 * 1024 + 37;
        var file = new V8FileDekContext(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1);
        var scope = new V8PinnedReadScope(file, 7);
        byte[] group = new byte[32], key = new byte[32];
        var dek = V8FileDekRecords.Wrap(key, group, file);
        var rows = Enumerable.Range(0, 3073).Select(i => new V8CompactPinnedRow(i,
            (i == 3072 ? 37 : size) + E2eeCrypto.ChunkOverhead + (i == 0 ? E2eeCrypto.SaltSize : 0),
            Convert.ToHexString(SHA256.HashData(BitConverter.GetBytes(i))), i % 3)).ToArray();
        var manifest = rows.Select(r => new V8PinnedChunkMetadata(r.Ordinal, r.Revision, r.CiphertextSha256)).ToArray();
        var layout = V8ReadManifestCommitment.Create(scope, length, size, new string('0', 32), manifest);
        byte[] metadata = E2eeCrypto.EncryptChunk(JsonSerializer.SerializeToUtf8Bytes(layout), key, int.MaxValue, [], false, algorithm: "chacha20-poly1305");
        var frame = V8CompactPinnedWire.Encode(new(scope, metadata, dek), rows);
        Assert.True(JsonSerializer.SerializeToUtf8Bytes(rows).Length > 128 * 1024);
        Assert.True(frame.Length < 128 * 1024);
        var decoded = await V8CompactPinnedWire.ReadAsync(new MemoryStream(frame), frame.Length, default);
        Assert.Equal(rows, decoded.Rows);
        Assert.Equal(metadata, decoded.Header.EncryptedMetadata);
        var verified = V8ReadManifestCommitment.OpenVerifiedLayout(scope, metadata, decoded.Header.Dek, group,
            decoded.Rows.Select(r => new V8PinnedChunkMetadata(r.Ordinal, r.Revision, r.CiphertextSha256)).ToArray());
        Assert.Equal(length, verified.PlaintextLength);
        Assert.Equal(3073, verified.Chunks.Count);
        // Well-framed mutation still fails the independently authenticated manifest digest.
        var tampered = frame.ToArray(); tampered[^1] ^= 1;
        var changed = await V8CompactPinnedWire.ReadAsync(new MemoryStream(tampered), tampered.Length, default);
        Assert.Throws<InvalidDataException>(() => V8ReadManifestCommitment.OpenVerifiedLayout(scope, metadata,
            changed.Header.Dek, group, changed.Rows.Select(r => new V8PinnedChunkMetadata(r.Ordinal, r.Revision, r.CiphertextSha256)).ToArray()));
        var next = scope with { ContentGeneration = 8 };
        Assert.Throws<InvalidDataException>(() => V8ReadManifestCommitment.OpenVerifiedLayout(next, metadata,
            decoded.Header.Dek, group, manifest));
        Console.WriteLine($"V8_COMPACT_PINNED_DECLARED_3GIB ROWS=3073 WIRE={frame.Length} SIGNED_DIGEST_MISMATCH_DENIED");
    }

    [Fact]
    public async Task ExactMaximumManifestIsBoundedAndOverMaximumIsRejected()
    {
        var file = new V8FileDekContext(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1);
        var header = new V8CompactPinnedHeader(new(file, 1), [1], V8FileDekRecords.Wrap(new byte[32], new byte[32], file));
        const int count = V8PinnedFileReader.MaxManifestChunks;
        string sha = new('A', 64);
        var rows = Enumerable.Range(0, count).Select(i => new V8CompactPinnedRow(i, 4096 + E2eeCrypto.ChunkOverhead, sha)).ToArray();
        byte[] bytes = V8CompactPinnedWire.Encode(header, rows);
        Assert.InRange(bytes.Length, count * 40, V8CompactPinnedWire.MaxBytes);
        var decoded = await V8CompactPinnedWire.ReadAsync(new MemoryStream(bytes), bytes.Length, default);
        Assert.Equal(count, decoded.Rows.Length);
        Assert.Equal(rows[^1], decoded.Rows[^1]);
        Assert.Throws<InvalidDataException>(() => V8CompactPinnedWire.Encode(header, [..rows, rows[^1] with { Ordinal = count }]));
        Console.WriteLine($"V8_COMPACT_PINNED_MAX_ROWS {count} WIRE={bytes.Length}");
    }

    [Fact]
    public async Task RejectsWrongVersionLengthCountTrailingAndTruncatedFrames()
    {
        var file = new V8FileDekContext(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1);
        var header = new V8CompactPinnedHeader(new(file, 1), [1], V8FileDekRecords.Wrap(new byte[32], new byte[32], file));
        var row = new V8CompactPinnedRow(0, E2eeCrypto.ChunkOverhead + E2eeCrypto.SaltSize, new string('0', 64));
        byte[] frame = V8CompactPinnedWire.Encode(header, [row]);
        async Task Bad(byte[] body, long? length) => await Assert.ThrowsAsync<InvalidDataException>(() =>
            V8CompactPinnedWire.ReadAsync(new MemoryStream(body), length, default));
        await Bad(frame, null);
        await Bad(frame, V8CompactPinnedWire.MaxBytes + 1L);
        await Bad(frame[..^1], frame.Length);
        await Bad([..frame, 0], frame.Length);
        await Bad(frame, frame.Length + 1L);
        var wrong = frame.ToArray(); wrong[4] = 2; await Bad(wrong, wrong.Length);
        wrong = frame.ToArray(); BinaryPrimitives.WriteInt32BigEndian(wrong.AsSpan(9), int.MaxValue); await Bad(wrong, wrong.Length);
        wrong = frame.ToArray(); BinaryPrimitives.WriteInt32BigEndian(wrong.AsSpan(wrong.Length - 40), -1); await Bad(wrong, wrong.Length);
        Assert.Throws<InvalidDataException>(() => V8CompactPinnedWire.Encode(header, [row with { Ordinal = 1 }]));
        Assert.Throws<InvalidDataException>(() => V8CompactPinnedWire.Encode(header, [row with { CiphertextSha256 = new string('Z', 64) }]));
        using var cancelled = new CancellationTokenSource(); cancelled.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => V8CompactPinnedWire.ReadAsync(new MemoryStream(frame), frame.Length, cancelled.Token));
    }
}
