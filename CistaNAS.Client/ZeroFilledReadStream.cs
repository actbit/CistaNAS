namespace CistaNAS.Client;

/// <summary>A fixed-length zero-only stream, used for new or explicitly truncated files.</summary>
internal sealed class ZeroFilledReadStream(long length) : Stream
{
    private long _position;

    public override bool CanRead => true;
    public override bool CanSeek => true;
    public override bool CanWrite => false;
    public override long Length { get; } = length >= 0 ? length : throw new ArgumentOutOfRangeException(nameof(length));
    public override long Position
    {
        get => _position;
        set
        {
            ArgumentOutOfRangeException.ThrowIfNegative(value);
            _position = value;
        }
    }

    public override int Read(Span<byte> destination)
    {
        if (_position >= Length)
            return 0;
        int count = (int)Math.Min(Length - _position, destination.Length);
        destination[..count].Clear();
        _position += count;
        return count;
    }

    public override int Read(byte[] buffer, int offset, int count)
        => Read(buffer.AsSpan(offset, count));

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        => cancellationToken.IsCancellationRequested
            ? ValueTask.FromCanceled<int>(cancellationToken)
            : ValueTask.FromResult(Read(buffer.Span));

    public override long Seek(long offset, SeekOrigin origin)
    {
        long start = origin switch
        {
            SeekOrigin.Begin => 0,
            SeekOrigin.Current => _position,
            SeekOrigin.End => Length,
            _ => throw new ArgumentOutOfRangeException(nameof(origin))
        };
        long next;
        try { next = checked(start + offset); }
        catch (OverflowException ex) { throw new IOException("Seek is outside the stream.", ex); }
        if (next < 0) throw new IOException("Cannot seek before the beginning of the stream.");
        return _position = next;
    }

    public override void Flush() { }
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
