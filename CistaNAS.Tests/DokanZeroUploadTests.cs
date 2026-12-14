using System.Net;
using System.Net.Http;
using System.Text;
using CistaNAS.Client;
using CistaNAS.Client.Api;

namespace CistaNAS.Tests;

public sealed class DokanZeroUploadTests
{
    [Theory]
    [InlineData(false, 0L, false)]
    [InlineData(false, 4097L, false)]
    [InlineData(false, 3L * 1024 * 1024 * 1024 + 7, false)]
    [InlineData(true, 3L * 1024 * 1024 * 1024 + 7, true)]
    public void SaveWithoutOldBytesOrDirtyRanges_UsesExactZeroFilledLength(bool truncate, long length, bool retry)
    {
        using var handler = new ZeroUploadHandler(length, retry);
        using var http = new HttpClient(handler) { BaseAddress = new Uri("https://test.invalid") };
        using var fs = new CistaNasFileSystem(new CistaNasApiClient(http), "synthetic");
        var state = new CistaNasFileSystem.PlainRangeWriteState(fs, "zero.bin", truncate ? "zero.bin" : null,
            truncate ? 100 : 0) { TruncatedAtOpen = truncate };
        try
        {
            state.SetDeclaredSize(length);
            if (retry)
            {
                Assert.Throws<HttpRequestException>(() => fs.UploadWriteState(state));
                Assert.True(state.HasPending);
                Assert.Equal(100, state.PersistedLength);
            }
            fs.UploadWriteState(state);
            Assert.Equal(length, state.PersistedLength);
            Assert.False(state.HasPending);
            Assert.Equal(retry ? 2 : 1, handler.Requests);
        }
        finally { state.Dispose(); }
    }

    private sealed class ZeroUploadHandler(long expectedLength, bool failFirst) : HttpMessageHandler
    {
        public int Requests { get; private set; }
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Assert.Equal(HttpMethod.Post, request.Method);
            Assert.Equal(expectedLength, request.Content!.Headers.ContentLength);
            Requests++;
            await using var input = await request.Content.ReadAsStreamAsync(ct);
            if (expectedLength < 10000)
            {
                using var retained = new MemoryStream();
                await input.CopyToAsync(retained, ct);
                Assert.Equal(expectedLength, retained.Length);
                Assert.All(retained.ToArray(), b => Assert.Equal(0, b));
            }
            else
            {
                // Observe the declared boundary at > 2 GiB without allocating or
                // transferring gigabytes. Test the first and last partial reads.
                byte[] sample = Enumerable.Repeat((byte)0xcc, 32).ToArray();
                Assert.Equal(sample.Length, await input.ReadAsync(sample, ct));
                Assert.All(sample, b => Assert.Equal(0, b));
                input.Seek(-3, SeekOrigin.End);
                Array.Fill(sample, (byte)0xcc);
                Assert.Equal(3, await input.ReadAsync(sample, ct));
                Assert.Equal(new byte[] { 0, 0, 0, 0xcc }, sample[..4]);
                Assert.Equal(0, await input.ReadAsync(sample, ct));
            }
            if (failFirst && Requests == 1) return new(HttpStatusCode.Conflict);
            return new(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    $$"""{"name":"zero.bin","length":{{expectedLength}},"createdAt":"2026-01-01T00:00:00Z","modifiedAt":"2026-01-01T00:00:00Z"}""",
                    Encoding.UTF8, "application/json")
            };
        }
    }
}
