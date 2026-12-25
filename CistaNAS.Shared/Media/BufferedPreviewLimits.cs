using System.Text.Json;

namespace CistaNAS.Shared.Media;

/// <summary>Client-local limits in MiB/KiB. Zero file/text limits retain the defaults for the particular preview path.</summary>
public sealed record BufferedPreviewLimits(int ImageFileMiB = 0, int ImageDecodedMiB = 128,
    int TextKiB = 0, int TotalMiB = 256)
{
    public const int MiB = 1024 * 1024;
    public static BufferedPreviewLimits DesktopDefault { get; } = new();
    public static BufferedPreviewLimits MobileDefault { get; } = new(TotalMiB: 192);

    public bool IsValid => ImageFileMiB is >= 0 and <= 128 && ImageDecodedMiB is >= 1 and <= 256
        && TextKiB is >= 0 and <= 16384 && TotalMiB is >= 8 and <= 1024;
    public int FileLimit(bool image, bool v8) => image
        ? (ImageFileMiB == 0 ? (v8 ? 8 : 32) : ImageFileMiB) * MiB
        : (TextKiB == 0 ? (v8 ? 64 : 2048) : TextKiB) * 1024;

    public static BufferedPreviewLimits Load(string? json, BufferedPreviewLimits fallback)
    {
        try
        {
            var value = json is null ? null : JsonSerializer.Deserialize<BufferedPreviewLimits>(json);
            return value is { IsValid: true } ? value : fallback;
        }
        catch (JsonException) { return fallback; }
    }

    public string Serialize()
    {
        if (!IsValid) throw new ArgumentOutOfRangeException(nameof(BufferedPreviewLimits));
        return JsonSerializer.Serialize(this);
    }
}

public sealed class BufferedPreviewLimitException(string detail)
    : IOException(detail + " 内部プレビューは行いません。必要なら明示的に保存してください。");

/// <summary>Thread-safe accounting for app-owned buffered previews. Not a process RSS or codec-internal memory limit.</summary>
public sealed class BufferedPreviewBudget
{
    private readonly object _gate = new();
    private BufferedPreviewLimits _limits;
    private long _reserved;
    public BufferedPreviewBudget(BufferedPreviewLimits limits)
    {
        if (!limits.IsValid) throw new ArgumentOutOfRangeException(nameof(limits));
        _limits = limits;
    }
    public BufferedPreviewLimits Limits { get { lock (_gate) return _limits; } }
    public long ReservedBytes { get { lock (_gate) return _reserved; } }

    public void SetLimits(BufferedPreviewLimits limits)
    {
        if (!limits.IsValid) throw new ArgumentOutOfRangeException(nameof(limits));
        lock (_gate) _limits = limits;
    }

    public Lease ReserveFile(long length, bool image, bool v8)
    {
        lock (_gate)
        {
            if (length < 0 || length > _limits.FileLimit(image, v8))
                throw new BufferedPreviewLimitException($"ファイルのサイズが設定上限（{(image ? _limits.FileLimit(true, v8) / BufferedPreviewLimits.MiB : _limits.FileLimit(false, v8) / 1024)} {(image ? "MiB" : "KiB")}）を超えています。");
            // Text includes the encoded input, UTF-16 result and transient decode buffer.
            return ReserveLocked(checked(length * (image ? 1L : 5L)));
        }
    }

    public Lease ReserveImage(long sourceBytes, long workingBytes)
    {
        lock (_gate)
        {
            if (sourceBytes <= 0 || workingBytes < sourceBytes ||
                sourceBytes > (long)_limits.ImageDecodedMiB * BufferedPreviewLimits.MiB)
                throw new BufferedPreviewLimitException("画像の展開後メモリが設定上限を超えています。");
            return ReserveLocked(workingBytes);
        }
    }

    private Lease ReserveLocked(long bytes)
    {
        if (bytes < 0 || bytes > (long)_limits.TotalMiB * BufferedPreviewLimits.MiB - _reserved)
            throw new BufferedPreviewLimitException("同時プレビューの合計RAM上限を超えています。");
        _reserved += bytes;
        return new Lease(this, bytes);
    }
    private void Release(long bytes) { lock (_gate) _reserved -= bytes; }

    public sealed class Lease : IDisposable
    {
        private BufferedPreviewBudget? _owner;
        private readonly long _bytes;
        internal Lease(BufferedPreviewBudget owner, long bytes) { _owner = owner; _bytes = bytes; }
        public void Dispose() => Interlocked.Exchange(ref _owner, null)?.Release(_bytes);
    }
}
