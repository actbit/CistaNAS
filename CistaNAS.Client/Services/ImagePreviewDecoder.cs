using Avalonia.Media.Imaging;
using SkiaSharp;
using CistaNAS.Shared.Media;

namespace CistaNAS.Client.Services;

/// <summary>圧縮サイズだけでは防げない巨大画像を拒否し、長辺を制限してRAMへ復号する。</summary>
public static class ImagePreviewDecoder
{
    private const int MaxSide = 1600;
    private const long MaxPixels = 32L * 1024 * 1024;

    public static Bitmap Decode(byte[] bytes) => DecodeCore(bytes, restrictV8: false, inspectAnimation: false, out _);

    /// <summary>Reports when the ordinary viewer can show only the first frame of an animated WebP.</summary>
    public static Bitmap Decode(byte[] bytes, out bool firstFrameOnly)
        => DecodeCore(bytes, restrictV8: false, inspectAnimation: true, out firstFrameOnly);

    public static Bitmap DecodeV8(byte[] bytes)
    {
        if (bytes.Length is 0 or > 8 * 1024 * 1024)
            throw new InvalidDataException("画像の表示上限は 8 MiB です。");
        return DecodeCore(bytes, restrictV8: true, inspectAnimation: false, out _);
    }

    public sealed class OwnedPreviewBitmap(Bitmap bitmap, BufferedPreviewBudget.Lease reservation) : IDisposable
    {
        private int _disposed;
        public Bitmap Bitmap { get; } = bitmap;
        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            try { Bitmap.Dispose(); }
            finally { reservation.Dispose(); }
        }
    }

    public static OwnedPreviewBitmap DecodeOwned(byte[] bytes, BufferedPreviewBudget budget, bool v8,
        out bool firstFrameOnly)
    {
        BufferedPreviewBudget.Lease? reservation = null;
        try
        {
            // Callers have a file reservation. Reserve conservative raster working memory
            // before decoding; the view owns this separately until its bitmap is cleared.
            Bitmap bitmap = DecodeCore(bytes, v8, !v8, out firstFrameOnly, (w, h) =>
            {
                long source = checked((long)w * h * 4);
                double scale = Math.Min(1d, MaxSide / (double)Math.Max(w, h));
                long target = checked((long)Math.Max(1, (int)Math.Ceiling(w * scale)) *
                    Math.Max(1, (int)Math.Ceiling(h * scale)) * 4);
                reservation = budget.ReserveImage(source, checked(source + target * 4));
            }, maxPixels: 64L * 1024 * 1024);
            var owned = new OwnedPreviewBitmap(bitmap, reservation!);
            reservation = null;
            return owned;
        }
        finally { reservation?.Dispose(); }
    }

    private static Bitmap DecodeCore(byte[] bytes, bool restrictV8, bool inspectAnimation, out bool firstFrameOnly, Action<int, int>? reserve = null, long maxPixels = MaxPixels)
    {
        using var probe = new MemoryStream(bytes, writable: false);
        using var codec = SKCodec.Create(probe);
        if (codec is null || codec.Info.Width <= 0 || codec.Info.Height <= 0)
            throw new InvalidDataException("画像を読み取れませんでした。");
        if (restrictV8 && codec.EncodedFormat is not (SKEncodedImageFormat.Png or SKEncodedImageFormat.Jpeg))
            throw new InvalidDataException("PNG または JPEG の画像を選んでください。");
        int width = codec.Info.Width, height = codec.Info.Height;
        if ((long)width * height > maxPixels)
        {
            if (reserve is not null) throw new BufferedPreviewLimitException("画像の画素数が表示上限を超えています。");
            throw new InvalidDataException("画像の画素数が表示上限を超えています。");
        }
        reserve?.Invoke(width, height);
        firstFrameOnly = inspectAnimation && codec.EncodedFormat == SKEncodedImageFormat.Webp
            && codec.FrameCount > 1;
        if (codec.EncodedFormat == SKEncodedImageFormat.Jpeg && codec.EncodedOrigin != SKEncodedOrigin.TopLeft)
            return DecodeOrientedJpeg(codec, width, height);

        using var stream = new MemoryStream(bytes, writable: false);
        return width >= height
            ? Bitmap.DecodeToWidth(stream, Math.Min(width, MaxSide))
            : Bitmap.DecodeToHeight(stream, Math.Min(height, MaxSide));
    }


    private static Bitmap DecodeOrientedJpeg(SKCodec codec, int width, int height)
    {
        // Keep the codec's native JPEG downsampling before allocating its pixel buffer.
        // The output image is independently bounded, including a 90° axis swap.
        float scale = Math.Min(1f, MaxSide / (float)Math.Max(width, height));
        var sampled = codec.GetScaledDimensions(scale);
        if (sampled.Width <= 0 || sampled.Height <= 0 || (long)sampled.Width * sampled.Height > MaxPixels)
            throw new InvalidDataException("画像のサンプルサイズが表示上限を超えています。");
        var info = new SKImageInfo(sampled.Width, sampled.Height, SKColorType.Bgra8888, SKAlphaType.Opaque);
        using var pixels = new SKBitmap(info);
        if (codec.GetPixels(info, pixels.GetPixels()) != SKCodecResult.Success)
            throw new InvalidDataException("画像を読み取れませんでした。");

        bool swapAxes = codec.EncodedOrigin is SKEncodedOrigin.LeftTop or SKEncodedOrigin.RightTop
            or SKEncodedOrigin.RightBottom or SKEncodedOrigin.LeftBottom;
        int displayWidth = swapAxes ? height : width;
        int displayHeight = swapAxes ? width : height;
        int targetWidth = Math.Clamp((int)Math.Round(displayWidth * scale), 1, MaxSide);
        int targetHeight = Math.Clamp((int)Math.Round(displayHeight * scale), 1, MaxSide);
        float w = sampled.Width, h = sampled.Height;
        float scaleX = targetWidth / (swapAxes ? h : w);
        float scaleY = targetHeight / (swapAxes ? w : h);

        // EXIF describes how to map a point from the encoded raster into display space.
        // Use the sampled pixel-edge rectangle so rotations/flips need no extra full-size bitmap.
        var (a, b, tx, c, d, ty) = codec.EncodedOrigin switch
        {
            SKEncodedOrigin.TopRight    => (-1f,  0f, w,  0f,  1f, 0f),
            SKEncodedOrigin.BottomRight => (-1f,  0f, w,  0f, -1f, h),
            SKEncodedOrigin.BottomLeft  => ( 1f,  0f, 0f, 0f, -1f, h),
            SKEncodedOrigin.LeftTop     => ( 0f,  1f, 0f, 1f,  0f, 0f),
            SKEncodedOrigin.RightTop    => ( 0f, -1f, h,  1f,  0f, 0f),
            SKEncodedOrigin.RightBottom => ( 0f, -1f, h, -1f,  0f, w),
            SKEncodedOrigin.LeftBottom  => ( 0f,  1f, 0f,-1f,  0f, w),
            _                           => ( 1f,  0f, 0f, 0f,  1f, 0f)
        };
        var transform = new SKMatrix(a * scaleX, b * scaleX, tx * scaleX,
            c * scaleY, d * scaleY, ty * scaleY, 0, 0, 1);
        using var oriented = new SKBitmap(targetWidth, targetHeight, SKColorType.Bgra8888, SKAlphaType.Opaque);
        using (var canvas = new SKCanvas(oriented))
        using (var source = SKImage.FromBitmap(pixels))
        {
            canvas.SetMatrix(transform);
            canvas.DrawImage(source, 0, 0, new SKSamplingOptions(SKFilterMode.Linear));
            canvas.Flush();
        }
        using var encoded = oriented.Encode(SKEncodedImageFormat.Png, 100)
            ?? throw new InvalidDataException("画像を表示できませんでした。");
        using var stream = encoded.AsStream();
        return new Bitmap(stream);
    }
}
