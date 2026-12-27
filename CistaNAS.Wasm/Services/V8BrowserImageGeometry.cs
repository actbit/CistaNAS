using System.Buffers.Binary;
using CistaNAS.Shared.Media;

namespace CistaNAS.Wasm.Services;

/// <summary>Bounded still PNG/JPEG preflight before browser decoder invocation.
/// Reject ambiguous geometry, multiple images and animation; do not use a
/// decoded raster to discover a hostile source size.</summary>
public sealed record V8BrowserImageGeometry(string MediaType, int Width, int Height)
{
    public const int MaxSide = 1600;
    private static ReadOnlySpan<byte> PngMagic => [137, 80, 78, 71, 13, 10, 26, 10];

    public static V8BrowserImageGeometry Read(ReadOnlySpan<byte> bytes)
    {
        if (bytes.StartsWith(PngMagic)) return ReadPng(bytes);
        if (bytes.StartsWith(new byte[] { 0xff, 0xd8 })) return ReadJpeg(bytes);
        throw Invalid();
    }

    public BufferedPreviewBudget.Lease Reserve(BufferedPreviewBudget budget, int encodedLength)
    {
        if (Width <= 0 || Height <= 0 || encodedLength <= 0) throw Invalid();
        long pixels = (long)Width * Height;
        if (pixels > 64L * 1024 * 1024)
            throw new BufferedPreviewLimitException("画像の画素数が表示上限を超えています。");
        long source = checked(pixels * 4);
        double scale = Math.Min(1d, MaxSide / (double)Math.Max(Width, Height));
        long target = checked((long)Math.Max(1, (int)Math.Ceiling(Width * scale))
            * Math.Max(1, (int)Math.Ceiling(Height * scale)) * 4);
        // Account for codec alignment, interop copies and conservative target
        // raster working memory; not a claim about the browser's process RSS.
        long padded = checked(((Width + 63L) / 64 * 64) * ((Height + 63L) / 64 * 64) * 4);
        return budget.ReserveImage(source, checked(padded + 4 * target + 2L * encodedLength));
    }

    private static V8BrowserImageGeometry ReadPng(ReadOnlySpan<byte> bytes)
    {
        int at = PngMagic.Length, width = 0, height = 0;
        bool header = false, data = false;
        while (at <= bytes.Length - 12)
        {
            uint length = BinaryPrimitives.ReadUInt32BigEndian(bytes.Slice(at, 4));
            if (length > bytes.Length - at - 12) throw Invalid();
            var type = bytes.Slice(at + 4, 4);
            var content = bytes.Slice(at + 8, checked((int)length));
            int next = checked(at + 12 + (int)length);
            if (!header)
            {
                if (!type.SequenceEqual("IHDR"u8) || length != 13) throw Invalid();
                uint w = BinaryPrimitives.ReadUInt32BigEndian(content[..4]);
                uint h = BinaryPrimitives.ReadUInt32BigEndian(content.Slice(4, 4));
                if (w is 0 or > int.MaxValue || h is 0 or > int.MaxValue
                    || content[10] != 0 || content[11] != 0 || content[12] > 1) throw Invalid();
                width = (int)w;
                height = (int)h;
                header = true;
            }
            else if (type.SequenceEqual("IHDR"u8) || type.SequenceEqual("acTL"u8)
                || type.SequenceEqual("fcTL"u8) || type.SequenceEqual("fdAT"u8)) throw Invalid();
            else if (type.SequenceEqual("IDAT"u8)) data = true;
            else if (type.SequenceEqual("IEND"u8))
            {
                if (length != 0 || next != bytes.Length || !data) throw Invalid();
                return new("image/png", width, height);
            }
            at = next;
        }
        throw Invalid();
    }

    private static V8BrowserImageGeometry ReadJpeg(ReadOnlySpan<byte> bytes)
    {
        int at = 2, width = 0, height = 0;
        bool inScan = false, sawScan = false;
        while (at < bytes.Length)
        {
            if (inScan)
            {
                // Entropy-coded data: FF00 is a stuffed byte; restart markers
                // do not change frame geometry. All other markers end a scan.
                while (at < bytes.Length && bytes[at] != 0xff) at++;
                if (at >= bytes.Length) break;
                int markerStart = at++;
                while (at < bytes.Length && bytes[at] == 0xff) at++;
                if (at >= bytes.Length) break;
                byte marker = bytes[at];
                if (marker == 0 || marker is >= 0xd0 and <= 0xd7) { at++; continue; }
                at = markerStart;
                inScan = false;
            }
            if (bytes[at++] != 0xff) throw Invalid();
            while (at < bytes.Length && bytes[at] == 0xff) at++;
            if (at >= bytes.Length) break;
            byte code = bytes[at++];
            if (code == 0xd9)
            {
                if (!sawScan || width <= 0 || height <= 0 || at != bytes.Length) throw Invalid();
                return new("image/jpeg", width, height);
            }
            if (code is 0 or 0x01 or 0xd8 or >= 0xd0 and <= 0xd7 || code == 0xdc
                || at > bytes.Length - 2) throw Invalid();
            int length = BinaryPrimitives.ReadUInt16BigEndian(bytes.Slice(at, 2));
            if (length < 2 || length > bytes.Length - at) throw Invalid();
            var segment = bytes.Slice(at + 2, length - 2);
            bool sof = code is >= 0xc0 and <= 0xcf && code is not (0xc4 or 0xc8 or 0xcc);
            if (!sof && code is not (0xc4 or 0xcc or 0xda or 0xdb or 0xdd or 0xfe)
                && code is not (>= 0xe0 and <= 0xef)) throw Invalid();
            if (sof)
            {
                if (width != 0 || sawScan || code is not (0xc0 or 0xc1 or 0xc2)
                    || segment.Length < 6 || segment[0] != 8) throw Invalid();
                height = BinaryPrimitives.ReadUInt16BigEndian(segment.Slice(1, 2));
                width = BinaryPrimitives.ReadUInt16BigEndian(segment.Slice(3, 2));
                int components = segment[5];
                if (height <= 0 || width <= 0 || components is not (1 or 3 or 4)
                    || segment.Length != 6 + 3 * components) throw Invalid();
            }
            if (code == 0xda)
            {
                if (width <= 0 || height <= 0 || segment.Length < 1) throw Invalid();
                inScan = sawScan = true;
            }
            at = checked(at + length);
        }
        throw Invalid();
    }

    private static InvalidDataException Invalid() => new("未対応または不正なPNG/JPEG画像です。");
}
