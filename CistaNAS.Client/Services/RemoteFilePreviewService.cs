using System.Buffers;
using System.Security.Cryptography;
using CistaNAS.Client.Api;
using CistaNAS.Client.Security;
using CistaNAS.FileSystem;

namespace CistaNAS.Client.Services;

/// <summary>A read-only preview session. The volume is never mounted as a Windows drive.</summary>
internal sealed class RemoteFilePreviewService(CistaNasApiClient api, string volume, E2eeFileSystem? e2ee)
    : IMountedFilePreviewService, IDisposable
{
    private bool _disposed;
    private const int RangeSize = 512 * 1024;
    public const int PdfLimit = 32 * 1024 * 1024;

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
        if (e2ee is not null)
        {
            var handle = await e2ee.OpenFileAsync(path, ct: ct);
            return new PreviewRangeStream(handle.Length, handle.ReadAsync, handle.Dispose, ct);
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
        }, null, ct);
    }

    public async Task<SecureBuffer> ReadAsync(string relative, CancellationToken ct)
    {
        int limit = MountedFilePreviewService.IsImage(relative) ? MountedFilePreviewService.ImageLimit
            : MountedFilePreviewService.IsText(relative) ? MountedFilePreviewService.TextLimit
            : IsPdf(relative) ? PdfLimit : throw new NotSupportedException("このファイル形式はプレビューできません。");
        using Stream stream = await OpenStreamAsync(relative, ct);
        if (stream.Length > limit) throw new IOException($"プレビュー上限は {limit / 1024 / 1024} MiB です。");
        var result = new SecureBuffer(new byte[checked((int)stream.Length)]);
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

    internal sealed class PreviewRangeStream(long length,
        Func<Memory<byte>, long, CancellationToken, ValueTask<int>> read,
        Action? close, CancellationToken lifetime) : Stream
    {
        private readonly CancellationTokenSource _stop = CancellationTokenSource.CreateLinkedTokenSource(lifetime);
        private long _position;
        private bool _disposed;
        public override bool CanRead => !_disposed;
        public override bool CanSeek => !_disposed;
        public override bool CanWrite => false;
        public override long Length => length;
        public override long Position { get => _position; set => Seek(value, SeekOrigin.Begin); }

        public override int Read(byte[] buffer, int offset, int count)
            => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

        public override int Read(Span<byte> buffer)
        {
            // LibVLC writes to native spans. Never rent a buffer proportional
            // to a decoder-provided request, and clear the rented plaintext.
            int count = Math.Min(buffer.Length, RangeSize);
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
            ObjectDisposedException.ThrowIf(_disposed, this);
            using var ct = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token, cancellationToken);
            ct.Token.ThrowIfCancellationRequested();
            int count = (int)Math.Min(Math.Min(buffer.Length, RangeSize), Math.Max(0L, length - _position));
            if (count == 0) return 0;
            int bytes = await read(buffer[..count], _position, ct.Token).ConfigureAwait(false);
            if (bytes != count) throw new EndOfStreamException("ファイルが読み取り中に変更されました。");
            _position += bytes;
            return bytes;
        }

        public override long Seek(long offset, SeekOrigin origin)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            long position = checked(offset + (origin switch
            {
                SeekOrigin.Begin => 0,
                SeekOrigin.Current => _position,
                SeekOrigin.End => length,
                _ => throw new ArgumentOutOfRangeException(nameof(origin))
            }));
            if (position < 0) throw new IOException("ファイルの先頭より前へ移動できません。");
            return _position = position;
        }

        public override void Flush() { }
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        protected override void Dispose(bool disposing)
        {
            if (disposing && !_disposed)
            {
                _disposed = true;
                _stop.Cancel();
                try { close?.Invoke(); }
                finally { _stop.Dispose(); }
            }
            base.Dispose(disposing);
        }
    }
}
