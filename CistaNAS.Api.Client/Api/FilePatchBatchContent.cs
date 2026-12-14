using System.Net;
using System.Net.Http.Headers;
using CistaNAS.Shared;

namespace CistaNAS.Client.Api;

internal sealed class FilePatchBatchContent : HttpContent
{
    private readonly List<(long Offset, ReadOnlyMemory<byte> Data)> _segments;
    private readonly byte[] _header;
    private readonly long _length;

    public FilePatchBatchContent(List<(long Offset, ReadOnlyMemory<byte> Data)> segments)
    {
        _segments = segments;
        var ranges = new List<FilePatchRange>();
        foreach (var (offset, data) in segments)
        {
            if (ranges.Count != 0 && ranges[^1].Offset + ranges[^1].Length == offset
                && ranges[^1].Length + data.Length <= int.MaxValue)
                ranges[^1] = ranges[^1] with { Length = ranges[^1].Length + data.Length };
            else
                ranges.Add(new(offset, data.Length));
        }
        _header = FilePatchBatch.EncodeHeader(ranges);
        _length = _header.Length + _segments.Sum(s => (long)s.Data.Length);
        Headers.ContentType = new MediaTypeHeaderValue(FilePatchBatch.MediaType);
    }

    // Sweep the write boundaries. The latest write wins on an overlap. Slices
    // reference the existing owned buffers rather than copying plaintext.
    internal static List<(long Offset, ReadOnlyMemory<byte> Data)> Normalize(IReadOnlyList<(long Offset, byte[] Data)> writes)
    {
        var segments = new List<(long Offset, ReadOnlyMemory<byte> Data)>();
        var events = new List<(long Position, int Index, bool Start)>();
        for (int i = 0; i < writes.Count; i++)
        {
            var (offset, data) = writes[i];
            ArgumentOutOfRangeException.ThrowIfNegative(offset);
            if (data.Length == 0) continue;
            events.Add((offset, i, true));
            events.Add((checked(offset + data.Length), i, false));
        }
        events.Sort(static (a, b) => a.Position.CompareTo(b.Position));
        var active = new SortedSet<int>();
        long prior = 0;
        int priorIndex = -1;
        foreach (var e in events)
        {
            if (e.Position > prior && active.Count != 0)
            {
                int index = active.Max;
                var (start, data) = writes[index];
                int end = checked((int)(e.Position - start));
                if (priorIndex == index && segments.Count > 0
                    && segments[^1].Offset + segments[^1].Data.Length == prior)
                {
                    long segmentStart = segments[^1].Offset;
                    int begin = checked((int)(segmentStart - start));
                    segments[^1] = (segmentStart, data.AsMemory(begin, end - begin));
                }
                else
                {
                    int begin = checked((int)(prior - start));
                    segments.Add((prior, data.AsMemory(begin, end - begin)));
                }
                priorIndex = index;
            }
            prior = e.Position;
            if (e.Start) active.Add(e.Index);
            else active.Remove(e.Index);
        }
        return segments;
    }

    protected override bool TryComputeLength(out long length) { length = _length; return true; }

    protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        => SerializeToStreamAsync(stream, context, CancellationToken.None);

    protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context, CancellationToken cancellationToken)
    {
        await stream.WriteAsync(_header, cancellationToken).ConfigureAwait(false);
        foreach (var (_, data) in _segments)
            await stream.WriteAsync(data, cancellationToken).ConfigureAwait(false);
    }
}
