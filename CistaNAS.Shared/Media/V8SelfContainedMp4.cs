using System.Buffers.Binary;
using System.Security.Cryptography;

namespace CistaNAS.Shared.Media;

/// <summary>Deliberately small, self-contained MP4 profile for the native V8 preview.
/// Only authenticated container metadata is buffered; mdat is never copied here.
/// Do not use this as a general-purpose MP4 parser.</summary>
public static class V8SelfContainedMp4
{
    private const int HeaderBytes = 8;
    private const int MetadataLimit = 512 * 1024;
    private const int FileLimit = 64 * 1024 * 1024;
    private const int MaxBoxes = 512;

    public static async Task VerifyAsync(Stream source, CancellationToken ct)
    {
        if (!source.CanRead || !source.CanSeek) throw Invalid();
        await VerifyAsync(source.Length, (position, target, stop) =>
        {
            source.Position = position;
            return source.ReadAsync(target, stop);
        }, ct).ConfigureAwait(false);
        source.Position = 0;
    }

    // Shared with Android's MediaDataSource path; the verifier does not own the range source.
    public static async Task VerifyAsync(long length,
        Func<long, Memory<byte>, CancellationToken, ValueTask<int>> read, CancellationToken ct)
    {
        if (length is < 24 or > FileLimit) throw Invalid();
        byte[] header = new byte[HeaderBytes];
        bool brand = false, movie = false, media = false;
        int budget = MaxBoxes;
        long position = 0;
        while (position < length)
        {
            ct.ThrowIfCancellationRequested();
            if (--budget < 0 || length - position < HeaderBytes) throw Invalid();
            await ReadExactlyAsync(position, header).ConfigureAwait(false);
            int bytes = CheckedLength(header, length - position);
            uint kind = U32(header.AsSpan(4));
            if (!brand && kind != Ftyp) throw Invalid();
            switch (kind)
            {
                case Ftyp when !brand && bytes is >= 16 and <= 256 && bytes % 4 == 0:
                    brand = true;
                    break;
                case Mdat when !media && bytes > HeaderBytes:
                    media = true;
                    break;
                case Free:
                    break;
                case Moov when !movie && bytes <= MetadataLimit:
                    byte[] metadata = new byte[bytes - HeaderBytes];
                    try
                    {
                        await ReadExactlyAsync(position + HeaderBytes, metadata).ConfigureAwait(false);
                        if (!VerifyMovie(metadata, ref budget)) throw Invalid();
                    }
                    finally { CryptographicOperations.ZeroMemory(metadata); }
                    movie = true;
                    break;
                default:
                    throw Invalid();
            }
            position += bytes;
        }
        ct.ThrowIfCancellationRequested();
        if (!brand || !movie || !media) throw Invalid();

        async Task ReadExactlyAsync(long offset, Memory<byte> destination)
        {
            for (int copied = 0; copied < destination.Length;)
            {
                ct.ThrowIfCancellationRequested();
                int count = await read(offset + copied, destination[copied..], ct).ConfigureAwait(false);
                if (count <= 0 || count > destination.Length - copied) throw Invalid();
                copied += count;
            }
        }
    }

    private static bool VerifyMovie(ReadOnlySpan<byte> data, ref int budget)
    {
        bool header = false, emptyMetadata = false;
        int tracks = 0, video = 0;
        while (!data.IsEmpty)
        {
            var body = Next(ref data, ref budget, out uint kind);
            if (kind == 0x6d766864 && !header) { header = true; continue; } // mvhd
            // FFmpeg writes an empty iTunes metadata wrapper even after -map_metadata -1.
            // Admit only that exact empty wrapper (no arbitrary metadata, handler or payload).
            if (kind == 0x75647461 && !emptyMetadata && body.SequenceEqual(EmptyMetadata))
            {
                emptyMetadata = true;
                continue;
            }
            if (kind != 0x7472616b || ++tracks > 2) return false; // trak only, no reference movie/metadata
            uint codec = VerifyContainer(body, ref budget, 0);
            if (codec == Avc1) video++;
        }
        return header && video == 1 && tracks >= 1;
    }

    private static uint VerifyContainer(ReadOnlySpan<byte> data, ref int budget, int level)
    {
        bool header = false, reference = false;
        uint codec = 0, handler = 0;
        while (!data.IsEmpty)
        {
            var body = Next(ref data, ref budget, out uint kind);
            switch ((level, kind))
            {
                case (0, 0x746b6864) when !header: header = true; break; // tkhd
                case (0, 0x65647473): // edts
                    if (Next(ref body, ref budget, out uint edit).Length < 8 || edit != 0x656c7374 || !body.IsEmpty)
                        throw Invalid();
                    break;
                case (0, 0x6d646961) when codec == 0: codec = VerifyContainer(body, ref budget, 1); break; // mdia
                case (1, 0x6d646864) when !header: header = true; break; // mdhd
                case (1, 0x68646c72) when body.Length >= 12 && handler == 0: handler = U32(body[8..]); break; // hdlr
                case (1, 0x6d696e66) when codec == 0: codec = VerifyContainer(body, ref budget, 2); break; // minf
                case (2, 0x766d6864 or 0x736d6864) when !header: header = true; break; // vmhd/smhd
                case (2, 0x64696e66) when !reference: VerifyDataReference(body, ref budget); reference = true; break;
                case (2, 0x7374626c) when codec == 0: codec = VerifyContainer(body, ref budget, 3); break;
                case (3, 0x73747364) when codec == 0: // stsd: exactly one ordinary AVC/AAC entry, local data entry 1
                    if (body.Length < 8 || U32(body) != 0 || U32(body[4..]) != 1) throw Invalid();
                    body = body[8..];
                    var entry = Next(ref body, ref budget, out codec);
                    if (!body.IsEmpty || codec is not (Avc1 or Mp4a)
                        || entry.Length < (codec == Avc1 ? 78 : 28) || BinaryPrimitives.ReadUInt16BigEndian(entry[6..]) != 1)
                        throw Invalid();
                    break;
                case (3, 0x73747473 or 0x73747363 or 0x7374737a or 0x7374636f or 0x636f3634
                    or 0x73747373 or 0x63747473 or 0x73677064 or 0x73626770): // local sample tables
                    break;
                default: throw Invalid();
            }
        }
        if (codec == 0 || (level != 3 && !header) || (level == 2 && !reference)
            || (level == 1 && handler != (codec == Avc1 ? 0x76696465u : 0x736f756eu))) throw Invalid();
        return codec;
    }

    private static void VerifyDataReference(ReadOnlySpan<byte> data, ref int budget)
    {
        var body = Next(ref data, ref budget, out uint kind);
        if (!data.IsEmpty || kind != 0x64726566 || body.Length != 20 || U32(body) != 0 || U32(body[4..]) != 1)
            throw Invalid();
        body = body[8..];
        var entry = Next(ref body, ref budget, out kind);
        if (!body.IsEmpty || kind != 0x75726c20 || entry.Length != 4 || U32(entry) != 1) throw Invalid();
    }

    private static ReadOnlySpan<byte> Next(ref ReadOnlySpan<byte> data, ref int budget, out uint kind)
    {
        if (--budget < 0 || data.Length < HeaderBytes) throw Invalid();
        int length = CheckedLength(data, data.Length);
        kind = U32(data[4..]);
        var body = data.Slice(HeaderBytes, length - HeaderBytes);
        data = data[length..];
        return body;
    }

    private static int CheckedLength(ReadOnlySpan<byte> data, long remaining)
    {
        uint length = U32(data);
        if (length < HeaderBytes || length > remaining || length > int.MaxValue) throw Invalid();
        return (int)length;
    }

    private static uint U32(ReadOnlySpan<byte> data) => BinaryPrimitives.ReadUInt32BigEndian(data);
    private static InvalidDataException Invalid() => new("自己完結した MP4 (H.264/AAC) だけを表示できます。");
    private static readonly byte[] EmptyMetadata = Convert.FromHexString(
        "000000356D657461000000000000002168646C7200000000000000006D6469726170706C00000000000000000000000008696C7374");
    private const uint Avc1 = 0x61766331, Mp4a = 0x6d703461;
    private const uint Ftyp = 0x66747970, Free = 0x66726565, Moov = 0x6d6f6f76, Mdat = 0x6d646174;
}
