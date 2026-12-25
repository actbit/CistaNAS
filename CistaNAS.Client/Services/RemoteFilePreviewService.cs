using System.Buffers;
using System.Security.Cryptography;
using CistaNAS.Client.Api;
using CistaNAS.Client.Security;
using CistaNAS.FileSystem;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Shared.Media;

namespace CistaNAS.Client.Services;

/// <summary>A read-only preview session. The volume is never mounted as a Windows drive.</summary>
internal sealed class RemoteFilePreviewService(CistaNasApiClient api, string volume, E2eeFileSystem? e2ee, BufferedPreviewBudget? budget = null)
    : IMountedFilePreviewService, IDisposable
{
    internal BufferedPreviewBudget Budget { get; } = budget ?? DesktopPreviewSettings.Budget;
    private bool _disposed;
    private const int RangeSize = 512 * 1024;
    public const int PdfLimit = 32 * 1024 * 1024;
    private const int PreviewReadAheadBytes = 128 * 1024;
    private const string PreviewReadAheadTtlSetting = "CISTANAS_PREVIEW_READ_AHEAD_TTL_MS";
    private const string LegacyVideoReadAheadTtlSetting = "CISTANAS_VIDEO_READ_AHEAD_TTL_MS";

    // Read per new preview session. A short ceiling limits how long already fetched
    // plaintext can be served before the next authenticated/ generation-checked read.
    internal static TimeSpan VideoReadAheadLifetime(string? setting)
        => TimeSpan.FromMilliseconds(int.TryParse(setting, out int milliseconds)
            ? Math.Clamp(milliseconds, 0, 2000) : 1000);

    public static bool IsVideo(string name) => Path.GetExtension(name).ToLowerInvariant() is
        ".mp4" or ".m4v" or ".mov" or ".mkv" or ".webm" or ".avi" or ".wmv" or ".mpg"
        or ".mpeg" or ".ts" or ".mts" or ".m2ts" or ".3gp" or ".ogv" or ".flv";
    public static bool IsPdf(string name) => string.Equals(Path.GetExtension(name), ".pdf", StringComparison.OrdinalIgnoreCase);

    public async Task<PreviewEntry[]> ListAsync(string relative, CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (e2ee is not null)
        {
            var entries = await e2ee.ListDirectoryAsync(relative, ct);
            return entries.Select(entry => new PreviewEntry(entry.Name, entry.Path, entry.IsDirectory)).ToArray();
        }

        string prefix = relative.Length == 0 ? "" : relative.Replace('\\', '/').TrimEnd('/') + "/";
        var files = await CistaNasApiClientFiles.ListFilesAsync(api, volume, ct);
        return files.Where(f => f.Name.StartsWith(prefix, StringComparison.Ordinal) && f.Name.Length > prefix.Length)
            .Select(f => f.Name[prefix.Length..])
            .Select(path => path.Split('/', 2))
            .Select(parts => new PreviewEntry(parts[0], prefix + parts[0], parts.Length == 2))
            .Distinct().OrderByDescending(entry => entry.IsFolder)
            .ThenBy(entry => entry.Name, StringComparer.OrdinalIgnoreCase).ToArray();
    }

    public async Task<Stream> OpenStreamAsync(string path, CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        // Cache policy depends on the read pattern, not the file extension.
        TimeSpan freshness = VideoReadAheadLifetime(Environment.GetEnvironmentVariable(PreviewReadAheadTtlSetting)
            ?? Environment.GetEnvironmentVariable(LegacyVideoReadAheadTtlSetting));
        if (e2ee is not null)
        {
            var handle = await e2ee.OpenFileAsync(path, ct: ct);
            return new PreviewRangeStream(handle.Length, handle.ReadAsync, handle.Dispose, ct,
                readAheadBytes: PreviewReadAheadBytes, readAheadLifetime: freshness);
        }
        var files = await CistaNasApiClientFiles.ListFilesAsync(api, volume, ct);
        var file = files.FirstOrDefault(f => string.Equals(f.Name, path, StringComparison.Ordinal))
            ?? throw new FileNotFoundException("ファイルが見つかりません。", path);
        var version = new FileRangeVersion(file.Length);
        return new PreviewRangeStream(file.Length, async (buffer, offset, token) =>
        {
            byte[] data = await api.DownloadFileRangeAsync(volume, path, offset, buffer.Length,
                token, requireExactRange: true, version: version).ConfigureAwait(false);
            try { data.AsSpan().CopyTo(buffer.Span); return data.Length; }
            finally { CryptographicOperations.ZeroMemory(data); }
        }, null, ct, readAheadBytes: PreviewReadAheadBytes, readAheadLifetime: freshness);
    }

    public async Task<SecureBuffer> ReadAsync(string relative, CancellationToken ct)
    {
        bool image = MountedFilePreviewService.IsImage(relative), pdf = IsPdf(relative);
        if (!image && !pdf && !MountedFilePreviewService.IsText(relative))
            throw new NotSupportedException("このファイル形式はプレビューできません。");
        using Stream stream = await OpenStreamAsync(relative, ct);
        long length = stream.Length;
        if (pdf && (length < 0 || length > PdfLimit)) throw new IOException("PDFプレビュー上限は 32 MiB です。");
        var lease = pdf ? null : Budget.ReserveFile(length, image, v8: false);
        SecureBuffer result;
        try { result = new SecureBuffer(new byte[checked((int)length)], lease); }
        catch { lease?.Dispose(); throw; }
        try
        {
            await stream.ReadExactlyAsync(result.Buffer, ct);
            return result;
        }
        catch { result.Dispose(); throw; }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        e2ee?.Dispose();
    }

    /// <summary>Takes ownership of an already authenticated and pinned reader. Kept separate
    /// from the ordinary/V7 opening paths until an authoritative V8 source is available.</summary>
    internal static PreviewRangeStream OpenPinnedV8Preview(V8PinnedFileReader reader)
    {
        ArgumentNullException.ThrowIfNull(reader);
        // Stream supports positive short reads; within the bounded window demand an exact
        // result. Stage it until the stream confirms that no new seek superseded it.
        return new PreviewRangeStream(reader.Length, (destination, offset, ct) =>
            reader.ReadAsync(offset, destination, ct), reader.Dispose, reader.Cancellation,
            readAheadBytes: 0, maxReadBytes: V8PinnedFileReader.MaxReadBytes, stageUntilCurrent: true);
    }

    internal sealed class PreviewRangeStream(long length,
        Func<Memory<byte>, long, CancellationToken, ValueTask<int>> read,
        Action? close, CancellationToken lifetime, int readAheadBytes = 0,
        TimeSpan? readAheadLifetime = null, TimeProvider? timeProvider = null,
        int maxReadBytes = RangeSize, bool stageUntilCurrent = false) : Stream
    {
        private readonly CancellationTokenSource _stop = CancellationTokenSource.CreateLinkedTokenSource(lifetime);
        private readonly int _maxReadBytes = maxReadBytes is > 0 and <= RangeSize
            ? maxReadBytes : throw new ArgumentOutOfRangeException(nameof(maxReadBytes));
        private readonly TimeSpan _maxAge = readAheadLifetime ?? TimeSpan.FromSeconds(1);
        private readonly ReadAheadWindow _ahead = new(readAheadLifetime ?? TimeSpan.FromSeconds(1), timeProvider);
        private readonly object _state = new();
        private readonly SemaphoreSlim _reads = new(1, 1);
        private long _position;
        private long _epoch;
        private long _windowVersion;
        private volatile bool _disposed;
        private CancellationTokenSource? _activeRead;
        public override bool CanRead => !_disposed;
        public override bool CanSeek => !_disposed;
        public override bool CanWrite => false;
        public override long Length => length;
        public override long Position { get { lock (_state) return _position; } set => Seek(value, SeekOrigin.Begin); }

        public override int Read(byte[] buffer, int offset, int count)
            => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

        public override int Read(Span<byte> buffer)
        {
            // LibVLC writes to native spans. Never rent a buffer proportional
            // to a decoder-provided request, and clear the rented plaintext.
            int count = Math.Min(buffer.Length, _maxReadBytes);
            byte[] scratch = ArrayPool<byte>.Shared.Rent(count);
            try
            {
                int bytes = Read(scratch, 0, count);
                scratch.AsSpan(0, bytes).CopyTo(buffer);
                return bytes;
            }
            finally { ArrayPool<byte>.Shared.Return(scratch, clearArray: true); }
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            CancellationTokenSource ct;
            lock (_state)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                ct = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token, cancellationToken);
            }
            using (ct)
            {
                await _reads.WaitAsync(ct.Token).ConfigureAwait(false);
                byte[]? pending = null;
                try
                {
                    int count, fetch;
                    long offset, epoch, windowVersion;
                    lock (_state)
                    {
                        ct.Token.ThrowIfCancellationRequested();
                        _activeRead = ct;
                        offset = _position;
                        epoch = _epoch;
                        windowVersion = _windowVersion;
                        count = (int)Math.Min(Math.Min(buffer.Length, _maxReadBytes), Math.Max(0L, length - offset));
                        if (count == 0) return 0;
                        int cached = _ahead.CopyAvailable(offset, buffer.Span[..count], clearWhenConsumed: true);
                        if (cached > 0)
                        {
                            _position += cached;
                            return cached;
                        }
                        int windowSize = _maxAge > TimeSpan.Zero ? Math.Min(readAheadBytes, _maxReadBytes) : 0;
                        fetch = (int)Math.Min(Math.Max(count, windowSize), length - offset);
                    }

                    // Never fetch more than one bounded window. Disk is not involved.
                    Memory<byte> target = fetch == count && !stageUntilCurrent ? buffer[..count]
                        : (pending = ArrayPool<byte>.Shared.Rent(fetch)).AsMemory(0, fetch);
                    int bytes = await read(target, offset, ct.Token).ConfigureAwait(false);
                    lock (_state)
                    {
                        ct.Token.ThrowIfCancellationRequested();
                        if (_disposed || epoch != _epoch)
                            throw new OperationCanceledException("A newer preview seek superseded this read.");
                        if (bytes != fetch) throw new EndOfStreamException("The file changed while reading the preview.");
                        if (pending is not null)
                        {
                            ClearAhead();
                            target[..count].CopyTo(buffer);
                            if (fetch > count && windowVersion == _windowVersion)
                            {
                                _ahead.Replace(pending, offset, bytes, pooled: true);
                                pending = null;
                            }
                        }
                        _position += count;
                        return count;
                    }
                }
                finally
                {
                    lock (_state) _activeRead = null;
                    if (pending is not null) ArrayPool<byte>.Shared.Return(pending, clearArray: true);
                    _reads.Release();
                }
            }
        }

        public override long Seek(long offset, SeekOrigin origin)
        {
            long position;
            CancellationTokenSource? prior = null;
            lock (_state)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                position = checked(offset + (origin switch
                {
                    SeekOrigin.Begin => 0,
                    SeekOrigin.Current => _position,
                    SeekOrigin.End => length,
                    _ => throw new ArgumentOutOfRangeException(nameof(origin)),
                }));
                if (position < 0) throw new IOException("Cannot seek before the start of the file.");
                if (position != _position)
                {
                    _position = position;
                    ++_epoch;
                    ClearAhead();
                    prior = _activeRead;
                }
            }
            CancelRead(prior);
            return position;
        }

        internal void DiscardReadAhead()
        {
            lock (_state)
            {
                if (_disposed) return;
                // A native read already in progress may finish, but cannot retain unused bytes
                // when a user seek has been requested. The ensuing stream seek sets its position.
                ++_windowVersion;
                ClearAhead();
            }
        }

        private static void CancelRead(CancellationTokenSource? active)
        {
            try { active?.Cancel(); }
            catch (ObjectDisposedException) { /* The previous read already completed. */ }
        }

        private void ClearAhead() => _ahead.Clear();

        public override void Flush() { }
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                lock (_state)
                {
                    if (_disposed) return;
                    _disposed = true;
                    ++_epoch;
                    ClearAhead();
                }
                try { _stop.Cancel(); }
                finally
                {
                    try { close?.Invoke(); }
                    finally { _stop.Dispose(); }
                }
            }
            base.Dispose(disposing);
        }
    }
}
