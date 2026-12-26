using System.Buffers.Binary;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace CistaNAS.Shared.Crypto.V8;

// Transport only. A parsed manifest is not authenticated: callers must bind it
// to independently verified encrypted metadata before opening any chunk.
internal sealed record V8CompactPinnedHeader(V8PinnedReadScope Scope, byte[] EncryptedMetadata, V8FileDekRecord Dek);
internal sealed record V8CompactPinnedRow(int Ordinal, int CiphertextLength, string CiphertextSha256, int Revision = 0);
internal sealed record V8CompactPinnedDescriptor(V8CompactPinnedHeader Header, V8CompactPinnedRow[] Rows);

internal static class V8CompactPinnedWire
{
    internal const string MediaType = "application/vnd.cistanas.v8-pinned-manifest";
    private const int PrefixBytes = 13, RowBytes = 40, MaxHeaderBytes = 8192;
    internal const int MaxBytes = PrefixBytes + MaxHeaderBytes + RowBytes * V8PinnedFileReader.MaxManifestChunks;
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        MaxDepth = 12, PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, AllowDuplicateProperties = false,
    };

    internal static byte[] Encode(V8CompactPinnedHeader header, IReadOnlyList<V8CompactPinnedRow> rows)
    {
        ValidateHeader(header);
        if (rows.Count is < 1 or > V8PinnedFileReader.MaxManifestChunks)
            throw new InvalidDataException("Invalid compact V8 manifest count.");
        byte[] encoded = JsonSerializer.SerializeToUtf8Bytes(header, Json);
        if (encoded.Length is < 1 or > MaxHeaderBytes) throw new InvalidDataException("Invalid compact V8 manifest header length.");
        byte[] body = new byte[PrefixBytes + encoded.Length + rows.Count * RowBytes];
        "C8PR"u8.CopyTo(body);
        body[4] = 1;
        BinaryPrimitives.WriteInt32BigEndian(body.AsSpan(5), encoded.Length);
        BinaryPrimitives.WriteInt32BigEndian(body.AsSpan(9), rows.Count);
        encoded.CopyTo(body, PrefixBytes);
        for (int i = 0; i < rows.Count; i++)
        {
            var row = rows[i];
            if (row is null || row.Ordinal != i || !ValidRow(row.CiphertextLength, row.Revision)
                || row.CiphertextSha256 is not { Length: 64 }) throw new InvalidDataException("Invalid compact V8 manifest entry.");
            Span<byte> target = body.AsSpan(PrefixBytes + encoded.Length + i * RowBytes, RowBytes);
            BinaryPrimitives.WriteInt32BigEndian(target, row.Revision);
            BinaryPrimitives.WriteInt32BigEndian(target[4..], row.CiphertextLength);
            try { Convert.FromHexString(row.CiphertextSha256).CopyTo(target[8..]); }
            catch (FormatException ex) { throw new InvalidDataException("Invalid compact V8 manifest hash.", ex); }
        }
        return body;
    }

    internal static async Task<V8CompactPinnedDescriptor> ReadAsync(Stream stream, long? length, CancellationToken ct)
    {
        if (length is null or < PrefixBytes + RowBytes + 1 or > MaxBytes)
            throw new InvalidDataException("Invalid compact V8 manifest wire length.");
        try
        {
            byte[] prefix = new byte[PrefixBytes];
            await stream.ReadExactlyAsync(prefix, ct).ConfigureAwait(false);
            int headerBytes = BinaryPrimitives.ReadInt32BigEndian(prefix.AsSpan(5));
            int count = BinaryPrimitives.ReadInt32BigEndian(prefix.AsSpan(9));
            if (!prefix.AsSpan(0, 4).SequenceEqual("C8PR"u8) || prefix[4] != 1
                || headerBytes is < 1 or > MaxHeaderBytes || count is < 1 or > V8PinnedFileReader.MaxManifestChunks
                || length != PrefixBytes + headerBytes + count * RowBytes)
                throw new InvalidDataException("Invalid compact V8 manifest frame.");
            byte[] encoded = new byte[headerBytes];
            await stream.ReadExactlyAsync(encoded, ct).ConfigureAwait(false);
            var header = JsonSerializer.Deserialize<V8CompactPinnedHeader>(encoded, Json);
            ValidateHeader(header);
            var rows = new V8CompactPinnedRow[count];
            // Fixed 40-byte records, read in bounded blocks to avoid one stream call per ordinal.
            byte[] block = new byte[RowBytes * Math.Min(count, 256)];
            for (int start = 0; start < count; start += 256)
            {
                ct.ThrowIfCancellationRequested();
                int entries = Math.Min(256, count - start);
                await stream.ReadExactlyAsync(block.AsMemory(0, entries * RowBytes), ct).ConfigureAwait(false);
                for (int i = 0; i < entries; i++)
                {
                    var row = block.AsSpan(i * RowBytes, RowBytes);
                    int revision = BinaryPrimitives.ReadInt32BigEndian(row);
                    int bodyLength = BinaryPrimitives.ReadInt32BigEndian(row[4..]);
                    if (!ValidRow(bodyLength, revision)) throw new InvalidDataException("Invalid compact V8 manifest row.");
                    rows[start + i] = new(start + i, bodyLength, Convert.ToHexString(row[8..]), revision);
                }
            }
            if (await stream.ReadAsync(prefix.AsMemory(0, 1), ct).ConfigureAwait(false) != 0)
                throw new InvalidDataException("Trailing compact V8 manifest data.");
            ct.ThrowIfCancellationRequested();
            return new(header!, rows);
        }
        catch (EndOfStreamException ex) { throw new InvalidDataException("Truncated compact V8 manifest.", ex); }
        catch (JsonException ex) { throw new InvalidDataException("Invalid compact V8 manifest header.", ex); }
    }

    private static void ValidateHeader(V8CompactPinnedHeader? header)
    {
        if (header is not { Scope: { File: { } file, ContentGeneration: > 0 }, EncryptedMetadata.Length: > 0 and <= 4096 }
            || !V8FileDekRecords.MatchesForStorage(header.Dek, file))
            throw new InvalidDataException("Invalid compact V8 manifest header.");
    }

    private static bool ValidRow(int length, int revision) => revision >= 0 && length >= E2eeCrypto.ChunkOverhead
        && length <= V8PinnedFileReader.MaxChunkBytes + E2eeCrypto.ChunkOverhead + E2eeCrypto.SaltSize;
}
