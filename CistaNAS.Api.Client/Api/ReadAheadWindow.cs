using System.Buffers;
using System.Security.Cryptography;

namespace CistaNAS.Client.Api;

/// <summary>A bounded, single-owner RAM window. The caller serializes access and
/// supplies only bytes from its already verified, version-pinned read.</summary>
public sealed class ReadAheadWindow(TimeSpan maxAge, TimeProvider? clock = null)
{
    private readonly TimeProvider _clock = clock ?? TimeProvider.System;
    private byte[]? _buffer;
    private long _offset;
    private int _length;
    private long _fetchedAt;
    private bool _pooled;

    public int CopyAvailable(long offset, Span<byte> destination,
        bool requireFull = false, bool clearWhenConsumed = false)
    {
        var buffer = _buffer;
        if (buffer is null) return 0;
        if (_clock.GetElapsedTime(_fetchedAt) >= maxAge)
        {
            Clear();
            return 0;
        }
        if (offset < _offset || offset - _offset >= _length || destination.IsEmpty) return 0;
        int start = (int)(offset - _offset);
        int count = Math.Min(destination.Length, _length - start);
        if (requireFull && count != destination.Length) return 0;
        buffer.AsSpan(start, count).CopyTo(destination);
        if (clearWhenConsumed && start + count == _length) Clear();
        return count;
    }

    // Transfers ownership; the caller must not retain or use the supplied buffer.
    public void Replace(byte[] buffer, long offset, int length, bool pooled = false)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        if ((uint)length > (uint)buffer.Length) throw new ArgumentOutOfRangeException(nameof(length));
        Clear();
        _buffer = buffer;
        _offset = offset;
        _length = length;
        _fetchedAt = _clock.GetTimestamp();
        _pooled = pooled;
    }

    public void Clear()
    {
        var buffer = _buffer;
        _buffer = null;
        _length = 0;
        if (buffer is null) return;
        CryptographicOperations.ZeroMemory(buffer);
        if (_pooled) ArrayPool<byte>.Shared.Return(buffer);
    }
}
