using Avalonia.Media.Imaging;
using PDFtoImage;
using SkiaSharp;

namespace CistaNAS.Client.Services;

internal static class PdfPreviewDecoder
{
    private const int MaxSide = 1600;

    internal static (Bitmap Image, int Count) Render(byte[] data, int page)
    {
        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS())
            throw new PlatformNotSupportedException("PDF プレビューは Windows・Linux・macOS に対応しています。");
        using var input = new MemoryStream(data, writable: false);
        int count = Conversion.GetPageCount(input, leaveOpen: true);
        if (page < 0 || page >= count) throw new InvalidDataException("PDF のページ番号が無効です。");
        input.Position = 0;
        var size = Conversion.GetPageSize(input, page, leaveOpen: true);
        if (!float.IsFinite(size.Width) || !float.IsFinite(size.Height) || size.Width <= 0 || size.Height <= 0)
            throw new InvalidDataException("PDF のページサイズが不正です。");
        double scale = MaxSide / (double)Math.Max(size.Width, size.Height);
        int width = Math.Clamp((int)(size.Width * scale), 1, MaxSide);
        int height = Math.Clamp((int)(size.Height * scale), 1, MaxSide);
        input.Position = 0;
        using var raster = Conversion.ToImage(input, page, leaveOpen: true,
            options: new RenderOptions(Width: width, Height: height, WithAnnotations: false, WithFormFill: false));
        using var image = SKImage.FromBitmap(raster);
        using var encoded = image.Encode(SKEncodedImageFormat.Png, 100)
            ?? throw new InvalidDataException("PDF のページを表示できませんでした。");
        using var output = encoded.AsStream();
        return (new Bitmap(output), count);
    }
}
