using Avalonia;
using CistaNAS.Client.Services;
using SkiaSharp;

namespace CistaNAS.Tests;

public sealed class ImagePreviewDecoderTests
{
    static ImagePreviewDecoderTests() => AppBuilder.Configure<Application>().UsePlatformDetect().SetupWithoutStarting();

    [Theory]
    [InlineData(8, 20, 8, 20)]
    [InlineData(100, 8000, 20, 1600)]
    [InlineData(8000, 100, 1600, 20)]
    public void PreviewNeverUpscalesAndBoundsBothOrientations(int width, int height, int expectedWidth, int expectedHeight)
    {
        using var source = new SKBitmap(width, height);
        source.Erase(SKColors.Blue);
        using var encoded = source.Encode(SKEncodedImageFormat.Png, 100);
        using var image = ImagePreviewDecoder.Decode(encoded.ToArray());
        Assert.Equal(new PixelSize(expectedWidth, expectedHeight), image.PixelSize);
    }

    [Fact]
    public void SmallCompressedImageWithExcessivePixels_IsRejected()
    {
        // A PNG header is enough to declare a huge raster; no large test allocation.
        using var source = new SKBitmap(1, 1);
        using var encoded = source.Encode(SKEncodedImageFormat.Png, 100);
        byte[] png = encoded.ToArray();
        System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(png.AsSpan(16, 4), 10000);
        System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(png.AsSpan(20, 4), 5000);
        uint crc = 0xffffffff;
        foreach (byte b in png.AsSpan(12, 17))
        {
            crc ^= b;
            for (int i = 0; i < 8; i++) crc = (crc >> 1) ^ ((crc & 1) != 0 ? 0xedb88320u : 0);
        }
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(png.AsSpan(29, 4), ~crc);
        var error = Assert.Throws<InvalidDataException>(() => ImagePreviewDecoder.Decode(png));
        Assert.Contains("画素数", error.Message);
    }

    [Theory]
    [InlineData(SKEncodedImageFormat.Png)]
    [InlineData(SKEncodedImageFormat.Jpeg)]
    public void V8RecognizesSupportedRasterFromContents(SKEncodedImageFormat format)
    {
        using var source = new SKBitmap(13, 7);
        source.Erase(SKColors.Blue);
        using var encoded = source.Encode(format, 90);
        using var image = ImagePreviewDecoder.DecodeV8(encoded.ToArray());
        Assert.Equal(new PixelSize(13, 7), image.PixelSize);
    }

    [Fact]
    public void OwnedRasterReservationSurvivesUntilActualBitmapDisposal()
    {
        using var source = new SKBitmap(13, 7);
        using var encoded = source.Encode(SKEncodedImageFormat.Png, 100);
        byte[] bytes = encoded.ToArray();
        var budget = new CistaNAS.Shared.Media.BufferedPreviewBudget(new(1, 1, 64, 8));
        using var file = budget.ReserveFile(bytes.Length, true, true);
        using var owned = ImagePreviewDecoder.DecodeOwned(bytes, budget, true, out _);
        Assert.Equal(new PixelSize(13, 7), owned.Bitmap.PixelSize);
        file.Dispose();
        Assert.True(budget.ReservedBytes > 0);
        owned.Dispose();
        Assert.Equal(0L, budget.ReservedBytes);
    }

    [Fact]
    public void V8RejectsWrongTypeAndOversizeBeforeRendering()
    {
        using var source = new SKBitmap(13, 7);
        using var encoded = source.Encode(SKEncodedImageFormat.Webp, 90);
        Assert.Throws<InvalidDataException>(() => ImagePreviewDecoder.DecodeV8(encoded.ToArray()));
        Assert.Throws<InvalidDataException>(() => ImagePreviewDecoder.DecodeV8("not an image"u8.ToArray()));
        Assert.Throws<InvalidDataException>(() => ImagePreviewDecoder.DecodeV8(new byte[8 * 1024 * 1024 + 1]));
    }

    [Fact]
    public void PdfPreviewRendersTheRequestedPageWithBoundedDimensions()
    {
        using var pdf = new MemoryStream();
        using (var document = SKDocument.CreatePdf(pdf))
        {
            document.BeginPage(400, 600).Clear(SKColors.White);
            document.EndPage();
            document.BeginPage(600, 400).Clear(SKColors.Blue);
            document.EndPage();
            document.Close();
        }

        var rendered = PdfPreviewDecoder.Render(pdf.ToArray(), 1);
        using var image = rendered.Image;
        Assert.Equal(2, rendered.Count);
        Assert.Equal(new PixelSize(1600, 1066), image.PixelSize);
    }


    [Theory]
    [InlineData(1, "0123")]
    [InlineData(2, "1032")]
    [InlineData(3, "3210")]
    [InlineData(4, "2301")]
    [InlineData(5, "0213")]
    [InlineData(6, "2031")]
    [InlineData(7, "3120")]
    [InlineData(8, "1302")]
    public void ValidExifJpegRendersOrientedPixelsInOrdinaryAndV8Preview(int orientation, string expected)
    {
        SKColor[] palette = [new(230, 24, 30), new(25, 183, 45), new(26, 48, 228), new(220, 211, 24)];
        using var source = new SKBitmap(160, 90);
        using (var canvas = new SKCanvas(source))
        using (var paint = new SKPaint())
        {
            for (int i = 0; i < palette.Length; i++)
            {
                paint.Color = palette[i];
                canvas.DrawRect(i % 2 * 80, i / 2 * 45, 80, 45, paint);
            }
            canvas.Flush();
        }
        byte[] jpeg = AddValidExifOrientation(source, orientation);
        foreach (bool v8 in new[] { false, true })
        {
            using var preview = v8 ? ImagePreviewDecoder.DecodeV8(jpeg) : ImagePreviewDecoder.Decode(jpeg);
            Assert.Equal(orientation >= 5 ? new PixelSize(90, 160) : new PixelSize(160, 90), preview.PixelSize);
            using var png = new MemoryStream();
            preview.Save(png);
            png.Position = 0;
            using var rendered = SKBitmap.Decode(png);
            Assert.NotNull(rendered);
            for (int i = 0; i < 4; i++)
            {
                var actual = rendered.GetPixel((1 + i % 2 * 2) * rendered.Width / 4,
                    (1 + i / 2 * 2) * rendered.Height / 4);
                var expectedPixel = palette[expected[i] - '0'];
                Assert.InRange((int)actual.Red, expectedPixel.Red - 12, expectedPixel.Red + 12);
                Assert.InRange((int)actual.Green, expectedPixel.Green - 12, expectedPixel.Green + 12);
                Assert.InRange((int)actual.Blue, expectedPixel.Blue - 12, expectedPixel.Blue + 12);
            }
        }
    }

    [Fact]
    public void CorrectedJpegStillBoundsTheOrientedLongestSide()
    {
        using var source = new SKBitmap(2400, 1200);
        source.Erase(SKColors.Blue);
        byte[] jpeg = AddValidExifOrientation(source, 6);
        using var preview = ImagePreviewDecoder.Decode(jpeg);
        Assert.Equal(new PixelSize(800, 1600), preview.PixelSize);
    }

    private static byte[] AddValidExifOrientation(SKBitmap image, int orientation)
    {
        using var encoded = image.Encode(SKEncodedImageFormat.Jpeg, 97);
        byte[] jpeg = encoded.ToArray();
        // Standard APP1 EXIF segment with one little-endian TIFF orientation field.
        byte[] exif =
        [
            0xff, 0xe1, 0x00, 0x22, 0x45, 0x78, 0x69, 0x66, 0x00, 0x00,
            0x49, 0x49, 0x2a, 0x00, 0x08, 0x00, 0x00, 0x00, 0x01, 0x00,
            0x12, 0x01, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, (byte)orientation, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00
        ];
        return [..jpeg.AsSpan(0, 2), ..exif, ..jpeg.AsSpan(2)];
    }


    [Fact]
    public void OrdinaryAnimatedWebpFlagsStaticPreview()
    {
        // Three ordinary 12 × 12 red/green/blue frames encoded losslessly by Pillow/libwebp,
        // each 600ms, loop enabled. The preview intentionally shows only the first frame.
        byte[] animated = Convert.FromBase64String("UklGRrQAAABXRUJQVlA4WAoAAAACAAAACwAACwAAQU5JTQYAAAAAAAAAAABBTk1GKAAAAAAAAAAAAAsAAAsAAFgCAAJWUDhMDwAAAC8LwAIABxD9j/4HIqL/AQBBTk1GKAAAAAAAAAAAAAsAAAsAAFgCAABWUDhMDwAAAC8LwAIAB1DAiP4HIqL/AQBBTk1GKAAAAAAAAAAAAAsAAAsAAFgCAABWUDhMDwAAAC8LwAIABxDR//4HIqL/AQA=");
        using var preview = ImagePreviewDecoder.Decode(animated, out bool firstFrameOnly);
        Assert.True(firstFrameOnly);
        Assert.Equal(new PixelSize(12, 12), preview.PixelSize);
        using var png = new MemoryStream();
        preview.Save(png);
        png.Position = 0;
        using var frame = SKBitmap.Decode(png);
        Assert.Equal(SKColors.Red, frame.GetPixel(6, 6));
    }

    [Fact]
    public void OrdinaryStillPngDoesNotFlagStaticPreview()
    {
        using var source = new SKBitmap(12, 12);
        source.Erase(new SKColor(18, 34, 172, 128));
        using var png = source.Encode(SKEncodedImageFormat.Png, 100);
        using var preview = ImagePreviewDecoder.Decode(png.ToArray(), out bool firstFrameOnly);
        Assert.False(firstFrameOnly);
        using var saved = new MemoryStream();
        preview.Save(saved);
        saved.Position = 0;
        using var rendered = SKBitmap.Decode(saved);
        Assert.Equal(128, rendered.GetPixel(6, 6).Alpha);
    }
}
