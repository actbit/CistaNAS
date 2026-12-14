using System.Buffers.Binary;

namespace CistaNAS.Shared;

public readonly record struct FilePatchRange(long Offset, long Length);

/// <summary>Versioned layout: count, sorted (offset, length) entries, then the concatenated bytes.</summary>
public static class FilePatchBatch
{
    public const string MediaType = "application/vnd.cistanas.file-patch-batch-v1";
    public const int MaxRanges = 65_536;
    public const int EntrySize = sizeof(long) + sizeof(int);

    public static byte[] EncodeHeader(IReadOnlyList<FilePatchRange> ranges)
    {
        if (ranges.Count is < 1 or > MaxRanges)
            throw new ArgumentOutOfRangeException(nameof(ranges));
        byte[] header = new byte[sizeof(int) + ranges.Count * EntrySize];
        BinaryPrimitives.WriteInt32LittleEndian(header, ranges.Count);
        for (int i = 0; i < ranges.Count; i++)
        {
            var entry = header.AsSpan(sizeof(int) + i * EntrySize, EntrySize);
            BinaryPrimitives.WriteInt64LittleEndian(entry, ranges[i].Offset);
            BinaryPrimitives.WriteInt32LittleEndian(entry[sizeof(long)..], checked((int)ranges[i].Length));
        }
        return header;
    }

    public static async Task<(FilePatchRange[] Ranges, long DataLength)> ReadHeaderAsync(
        Stream stream, long requestLength, CancellationToken ct)
    {
        byte[] countBytes = new byte[sizeof(int)];
        if (requestLength < countBytes.Length) throw new InvalidDataException("Missing patch batch header.");
        await stream.ReadExactlyAsync(countBytes, ct);
        int count = BinaryPrimitives.ReadInt32LittleEndian(countBytes);
        if (count is < 1 or > MaxRanges || requestLength < sizeof(int) + count * EntrySize)
            throw new InvalidDataException("Invalid patch batch count.");

        byte[] table = new byte[count * EntrySize];
        await stream.ReadExactlyAsync(table, ct);
        long remaining = requestLength - sizeof(int) - table.Length;
        long dataLength = remaining;
        long priorEnd = 0;
        var ranges = new FilePatchRange[count];
        for (int i = 0; i < count; i++)
        {
            var entry = table.AsSpan(i * EntrySize, EntrySize);
            long offset = BinaryPrimitives.ReadInt64LittleEndian(entry);
            int length = BinaryPrimitives.ReadInt32LittleEndian(entry[sizeof(long)..]);
            if (offset < priorEnd || length <= 0 || length > remaining || offset > long.MaxValue - length)
                throw new InvalidDataException("Invalid patch batch range.");
            priorEnd = offset + length;
            remaining -= length;
            ranges[i] = new(offset, length);
        }
        if (remaining != 0) throw new InvalidDataException("Patch batch length does not match its payload.");
        return (ranges, dataLength);
    }
}
