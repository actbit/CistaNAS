using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json;
using CistaNAS.Shared.Crypto;

namespace CistaNAS.Tests;

public sealed class E2eeNewUploadReceiptTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task NegotiatedUploadRetriesOnlyTheSameFinalizeRequest(bool browser)
    {
        using var handler = new SaveReceiptFixture();
        using var http = new HttpClient(handler) { BaseAddress = new Uri("http://test/") };
        if (browser)
        {
            var api = new CistaNAS.Wasm.Services.E2eeApiClient(http);
            var entry = await api.CreateFileAsync("vol", "name", 64, 1);
            await api.FinalizeNewFileAsync("vol", entry.FileId, 64, entry.WriteLeaseToken!, 1);
        }
        else
        {
            var api = new CistaNAS.Client.Api.CistaNasApiClient(http);
            var (id, token) = await api.CreateFileAsync("vol", "name", 64, 1);
            Assert.Equal(12, await api.FinalizeNewFileAsync("vol", id, 64, token, 1));
        }
        Assert.Equal(2, handler.FinalizeRequests);
        Assert.Equal(1, handler.Published);
        Assert.Equal(0, handler.Unexpected);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task StaleAuthorityRefusalIsNotRetriedOrTreatedAsSuccess(bool browser)
    {
        using var handler = new SaveReceiptFixture { RejectEpoch = true };
        using var http = new HttpClient(handler) { BaseAddress = new Uri("http://test/") };
        if (browser)
        {
            var api = new CistaNAS.Wasm.Services.E2eeApiClient(http);
            var entry = await api.CreateFileAsync("vol", "name", 64, 1);
            await Assert.ThrowsAsync<E2eeSaveAuthorityChangedException>(() =>
                api.FinalizeNewFileAsync("vol", entry.FileId, 64, entry.WriteLeaseToken!, 1));
        }
        else
        {
            var api = new CistaNAS.Client.Api.CistaNasApiClient(http);
            var (id, token) = await api.CreateFileAsync("vol", "name", 64, 1);
            await Assert.ThrowsAsync<E2eeSaveAuthorityChangedException>(() =>
                api.FinalizeNewFileAsync("vol", id, 64, token, 1));
        }
        Assert.Equal(1, handler.FinalizeRequests);
        Assert.Equal(0, handler.Published);
        Assert.Equal(0, handler.Unexpected);
    }

    private sealed class SaveReceiptFixture : HttpMessageHandler
    {
        private string? _firstBody;
        private static readonly Guid Epoch = Guid.Parse("40b56893b32a4025bfc09b197e9d143b");
        internal int FinalizeRequests, Published, Unexpected;
        internal bool RejectEpoch { get; init; }
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            string path = request.RequestUri!.AbsolutePath;
            if (path.EndsWith("/create-file", StringComparison.Ordinal))
            {
                var response = new HttpResponseMessage(HttpStatusCode.Created)
                {
                    Content = JsonContent.Create(new { fileId = "fixture", encryptedName = "name",
                        writeLeaseToken = "fixture-lease", uploadPending = true }),
                };
                response.Headers.Add(E2eeTransferProtocol.SaveReceiptVersionHeader, "1");
                response.Headers.Add(E2eeTransferProtocol.SaveAuthorityEpochHeader, Epoch.ToString("N"));
                return response;
            }
            if (request.Method == HttpMethod.Patch && path.Contains("/finalize-file/", StringComparison.Ordinal))
            {
                string body = await request.Content!.ReadAsStringAsync(ct);
                using var payload = JsonDocument.Parse(body);
                Guid id = payload.RootElement.GetProperty("operationId").GetGuid();
                Assert.NotEqual(Guid.Empty, id);
                Assert.Equal(0, payload.RootElement.GetProperty("expectedContentGeneration").GetInt64());
                Assert.Equal(Epoch, payload.RootElement.GetProperty("expectedAuthorityEpoch").GetGuid());
                FinalizeRequests++;
                if (RejectEpoch)
                    return new HttpResponseMessage(HttpStatusCode.Conflict)
                    {
                        Content = JsonContent.Create(new { code = E2eeTransferProtocol.SaveAuthorityChanged }),
                    };
                if (_firstBody is null)
                {
                    _firstBody = body;
                    Published++;
                    throw new HttpRequestException("fixture received no response after publication");
                }
                Assert.Equal(_firstBody, body);
                var response = new HttpResponseMessage(HttpStatusCode.OK);
                response.Headers.Add(E2eeTransferProtocol.CommittedSaveIdHeader, id.ToString("N"));
                response.Headers.Add(E2eeTransferProtocol.ContentGenerationHeader, "12");
                return response;
            }
            Unexpected++;
            return new HttpResponseMessage(HttpStatusCode.BadRequest);
        }
    }
}
