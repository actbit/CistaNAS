using System.Runtime.InteropServices;
using System.Text.Json;
using Avalonia.Controls;
using Avalonia.Input.Platform;
using Avalonia.Platform.Storage;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto.V8;
using SkiaSharp;

namespace CistaNAS.Client.Services;

public static class V8ContactQrFiles
{
    private const int MaxEncodedBytes = 4 * 1024 * 1024;
    private static readonly FilePickerFileType Png = new("PNG") { Patterns = ["*.png"], MimeTypes = ["image/png"] };
    private static readonly FilePickerFileType Jpeg = new("JPEG") { Patterns = ["*.jpg", "*.jpeg"], MimeTypes = ["image/jpeg"] };
    private static readonly JsonSerializerOptions CardJson = new(JsonSerializerDefaults.Web);

    public static async Task<bool> ExportAsync(Control control, V8ContactIdentityCard card, CancellationToken ct)
    {
        if (TopLevel.GetTopLevel(control)?.StorageProvider is not { CanSave: true } storage)
            throw new InvalidOperationException("Local save is not available.");
        using var file = await storage.SaveFilePickerAsync(new()
        {
            Title = "V8 署名指紋 QR を保存", SuggestedFileName = "cistanas-v8-contact.png",
            DefaultExtension = "png", FileTypeChoices = [Png],
        });
        ct.ThrowIfCancellationRequested();
        if (file is null) return false;
        var bytes = await Task.Run(() => EncodePng(card), ct);
        ct.ThrowIfCancellationRequested();
        await using var output = await file.OpenWriteAsync();
        if (output.CanSeek) output.SetLength(0);
        await output.WriteAsync(bytes, ct);
        return true;
    }

    public static async Task<bool> CopyCardAsync(Control control, V8ContactIdentityCard card, CancellationToken ct)
    {
        if (TopLevel.GetTopLevel(control)?.Clipboard is not { } clipboard) return false;
        ct.ThrowIfCancellationRequested();
        await clipboard.SetTextAsync(JsonSerializer.Serialize(card, CardJson));
        return true;
    }

    public static async Task<V8ContactQr.Candidate?> ImportAsync(Control control, CancellationToken ct)
    {
        if (TopLevel.GetTopLevel(control)?.StorageProvider is not { CanOpen: true } storage)
            throw new InvalidOperationException("Local image picking is not available.");
        var files = await storage.OpenFilePickerAsync(new()
        {
            Title = "本人から受け取った V8 署名指紋 QR", FileTypeFilter = [Png, Jpeg], AllowMultiple = false,
        });
        if (files.Count == 0) return null;
        using var file = files[0];
        ct.ThrowIfCancellationRequested();
        await using var input = await file.OpenReadAsync();
        using var buffer = new MemoryStream();
        byte[] chunk = new byte[65536];
        for (int read; (read = await input.ReadAsync(chunk, ct)) != 0;)
        {
            if (buffer.Length + read > MaxEncodedBytes) throw new InvalidDataException("Image exceeds 4 MiB.");
            buffer.Write(chunk, 0, read);
        }
        byte[] bytes = buffer.ToArray();
        return await Task.Run(() => DecodeImage(bytes), ct);
    }

    internal static byte[] EncodePng(V8ContactIdentityCard card)
    {
        var code = V8ContactQr.Encode(card);
        using var bitmap = new SKBitmap(new SKImageInfo(code.Width, code.Height, SKColorType.Bgra8888, SKAlphaType.Premul));
        if (bitmap.RowBytes != code.Width * 4) throw new InvalidOperationException("Unexpected QR bitmap stride.");
        Marshal.Copy(code.Pixels, 0, bitmap.GetPixels(), code.Pixels.Length);
        using var data = bitmap.Encode(SKEncodedImageFormat.Png, 100);
        return data?.ToArray() ?? throw new InvalidDataException("QR PNG encoding failed.");
    }

    internal static V8ContactQr.Candidate DecodeImage(byte[] bytes)
    {
        if (bytes.Length is < 1 or > MaxEncodedBytes) throw new InvalidDataException("Image exceeds 4 MiB.");
        using var source = new MemoryStream(bytes, writable: false);
        using var codec = SKCodec.Create(source);
        if (codec is null || codec.EncodedFormat is not (SKEncodedImageFormat.Png or SKEncodedImageFormat.Jpeg)
            || codec.Info.Width is < 1 or > V8ContactQr.MaxImageSide
            || codec.Info.Height is < 1 or > V8ContactQr.MaxImageSide)
            throw new InvalidDataException("Only bounded PNG/JPEG images are accepted.");
        using var bitmap = SKBitmap.Decode(codec, new SKImageInfo(codec.Info.Width, codec.Info.Height,
            SKColorType.Bgra8888, SKAlphaType.Unpremul));
        if (bitmap is null || bitmap.RowBytes != bitmap.Width * 4)
            throw new InvalidDataException("Image decoding failed.");
        return V8ContactQr.Decode(bitmap.Bytes, bitmap.Width, bitmap.Height);
    }
}
