using System.Net.Http;
using CistaNAS.Client;
using CistaNAS.Client.Api;
using CistaNAS.Shared;

namespace CistaNAS.Tests;

public sealed class DokanAtomicBatchTests
{
    [Fact]
    public void FailedSaveDoesNotPublishFirstRangeAndCanRetryWithLastWriteWinning()
    {
        byte[] original = Enumerable.Repeat((byte)7, 12).ToArray();
        using var handler = new BatchHandler(original);
        using var http = new HttpClient(handler) { BaseAddress = new Uri("https://test.invalid") };
        using var fileSystem = new CistaNasFileSystem(new CistaNasApiClient(http), "vol");
        var state = new CistaNasFileSystem.PlainRangeWriteState(fileSystem, "file.txt", "file.txt", original.Length);
        try
        {
            state.Write([1, 2, 3], 0, 3, 2);
            state.Write([9], 0, 1, 9);
            state.Write([4, 5], 0, 2, 3);

            Assert.Throws<HttpRequestException>(() => fileSystem.UploadWriteState(state));
            Assert.Equal(original, handler.Published);
            Assert.True(state.HasPending);
            Assert.Equal(1, handler.Requests);

            fileSystem.UploadWriteState(state);
            Assert.Equal(new byte[] { 7, 7, 1, 4, 5, 7, 7, 7, 7, 9, 7, 7 }, handler.Published);
            Assert.Equal(2, handler.Requests);
            Assert.False(state.HasPending);
        }
        finally { state.Dispose(); }
    }

    [Theory]
    [InlineData(4)]
    [InlineData(30)]
    [InlineData(33)]
    public async Task InvalidWireLengthCannotBeParsed(int reportedLength)
    {
        var header = FilePatchBatch.EncodeHeader([new(2, 2), new(9, 2)]);
        using var stream = new MemoryStream(header.Concat(new byte[4]).ToArray());
        await Assert.ThrowsAsync<InvalidDataException>(
            () => FilePatchBatch.ReadHeaderAsync(stream, reportedLength, default));
    }

    [Fact]
    public async Task OverlappingWireRangesAreRejected()
    {
        var header = FilePatchBatch.EncodeHeader([new(2, 4), new(5, 2)]);
        using var stream = new MemoryStream(header.Concat(new byte[6]).ToArray());
        await Assert.ThrowsAsync<InvalidDataException>(
            () => FilePatchBatch.ReadHeaderAsync(stream, stream.Length, default));
    }

    private sealed class BatchHandler(byte[] original) : HttpMessageHandler
    {
        public byte[] Published { get; private set; } = original;
        public int Requests { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Assert.Equal(HttpMethod.Patch, request.Method);
            Requests++;
            using var body = new MemoryStream(await request.Content!.ReadAsByteArrayAsync(ct));
            if (request.Content.Headers.ContentType?.MediaType != FilePatchBatch.MediaType)
            {
                // Legacy regression: disjoint PATCH calls could publish a prefix
                // then fail. This branch makes the old implementation fail this test.
                if (Requests == 2) return new(HttpStatusCode.BadRequest);
                int off = int.Parse(request.RequestUri!.Query["?offset=".Length..]);
                var updated = Published.ToArray();
                body.ToArray().CopyTo(updated, off);
                Published = updated;
                return new(HttpStatusCode.OK)
                {
                    Content = new StringContent("{\"name\":\"file.txt\",\"length\":12,\"createdAt\":\"2026-01-01T00:00:00Z\",\"modifiedAt\":\"2026-01-01T00:00:00Z\"}"),
                };
            }

            Assert.Empty(request.RequestUri!.Query);
            Assert.Equal(body.Length, request.Content.Headers.ContentLength!.Value);
            var (ranges, _) = await FilePatchBatch.ReadHeaderAsync(body, body.Length, ct);
            var staged = Published.ToArray();
            foreach (var range in ranges)
                await body.ReadExactlyAsync(staged.AsMemory((int)range.Offset, (int)range.Length), ct);

            if (Requests == 1) return new(HttpStatusCode.BadRequest);
            Published = staged;
            return new(HttpStatusCode.OK);
        }
    }
}
