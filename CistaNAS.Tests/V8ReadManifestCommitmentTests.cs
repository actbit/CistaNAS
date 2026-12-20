using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Tests;

public sealed class V8ReadManifestCommitmentTests
{
    [Fact]
    public void CompactAuthenticatedHeaderBindsMoreThanThreeGiBOfDeclaredManifestWithoutReadingFileBytes()
    {
        const int chunkSize = 1024 * 1024;
        const long length = 3L * 1024 * 1024 * 1024 + 37;
        var (scope, dek) = Fixture();
        var rows = Enumerable.Range(0, 3073).Select(Row).ToArray();
        var committed = V8ReadManifestCommitment.Create(scope, length, chunkSize, new string('0', 32), rows);
        Assert.True(JsonSerializer.SerializeToUtf8Bytes(committed).Length < 512);
        var bound = V8ReadManifestCommitment.Bind(scope, committed, dek, rows);
        Assert.Equal((length, chunkSize, 3073), (bound.PlaintextLength, bound.ChunkSize, bound.Chunks.Count));
        Assert.Equal(rows[^1], bound.Chunks[^1]);
        rows[^1] = Row(0);
        Assert.Equal(3072, bound.Chunks[^1].Ordinal);
    }

    [Fact]
    public void RejectsAnyChangeToTheExpectedGenerationGeometryOrOrderedCiphertextEntries()
    {
        var (scope, dek) = Fixture();
        const int size = 4096;
        V8PinnedChunkMetadata[] rows = [Row(0), Row(1)];
        var header = V8ReadManifestCommitment.Create(scope, 4097, size, new string('0', 32), rows);
        Assert.Equal(rows, V8ReadManifestCommitment.Bind(scope, header, dek, rows).Chunks);

        var next = scope with { ContentGeneration = scope.ContentGeneration + 1 };
        Assert.Throws<InvalidDataException>(() => V8ReadManifestCommitment.Bind(next, header, dek, rows));
        Assert.Throws<InvalidDataException>(() => V8ReadManifestCommitment.Bind(next, header with { Scope = next }, dek, rows));
        Assert.Throws<InvalidDataException>(() => V8ReadManifestCommitment.Bind(scope, header with { PlaintextLength = 4098 }, dek, rows));
        Assert.Throws<InvalidDataException>(() => V8ReadManifestCommitment.Bind(scope, header with { FileSaltHex = new string('1', 32) }, dek, rows));
        Assert.Throws<InvalidDataException>(() => V8ReadManifestCommitment.Bind(scope, header, dek, [rows[1], rows[0]]));
        Assert.Throws<InvalidDataException>(() => V8ReadManifestCommitment.Bind(scope, header, dek,
            [rows[0], rows[1] with { Revision = rows[1].Revision + 1 }]));
        Assert.Throws<InvalidDataException>(() => V8ReadManifestCommitment.Bind(scope, header, dek,
            [rows[0], rows[1] with { CiphertextSha256 = new string('a', 64) }]));
    }

    [Fact]
    public void RefusesMalformedHexAndOverCapManifestBeforeUsingAnyEntries()
    {
        var (scope, dek) = Fixture();
        var header = V8ReadManifestCommitment.Create(scope, 1, 4096, new string('0', 32), [Row(0)]);
        Assert.Throws<InvalidDataException>(() => V8ReadManifestCommitment.Bind(scope,
            header with { OrderedChunksSha256 = new string('Z', 64) }, dek, [Row(0)]));
        Assert.Throws<InvalidDataException>(() => V8ReadManifestCommitment.Create(scope,
            4096L * (V8PinnedFileReader.MaxManifestChunks + 1L), 4096, new string('0', 32), []));
    }

    private static V8PinnedChunkMetadata Row(int index) => new(index, 0,
        Convert.ToHexString(SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(
            FormattableString.Invariant($"fixture-only-ciphertext-digest-{index}")))));

    private static (V8PinnedReadScope Scope, V8FileDekRecord Dek) Fixture()
    {
        var file = new V8FileDekContext(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1);
        return (new(file, 1), V8FileDekRecords.Wrap(new byte[32], new byte[32], file));
    }
}
