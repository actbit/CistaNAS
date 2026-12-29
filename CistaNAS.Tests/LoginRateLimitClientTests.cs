using System.Net.Http.Headers;
using CistaNAS.Client.Api;
using CistaNAS.Shared;
using CistaNAS.Wasm.Services;

namespace CistaNAS.Tests;

public sealed class LoginRateLimitClientTests
{
    [Theory]
    [InlineData(60)]
    [InlineData(1)]
    [InlineData(0)]
    [InlineData(null)]
    public async Task BothLoginClientsReportRateLimitWithoutRetry(int? delay)
    {
        using var nativeHandler = new Reply(delay);
        using var nativeHttp = new HttpClient(nativeHandler) { BaseAddress = new Uri("https://fixture.invalid/") };
        var nativeClient = new CistaNasApiClient(nativeHttp);
        var nativeError = await Assert.ThrowsAsync<LoginRateLimitException>(
            () => nativeClient.LoginAsync("fixture", "synthetic"));
        using var browserHandler = new Reply(delay);
        using var browserHttp = new HttpClient(browserHandler) { BaseAddress = new Uri("https://fixture.invalid/") };
        var browserClient = new AuthApiClient(browserHttp);
        var browserError = await Assert.ThrowsAsync<LoginRateLimitException>(
            () => browserClient.LoginAsync("fixture", "synthetic"));
        Assert.Equal(delay is > 0 ? delay : null, nativeError.RetryAfterSeconds);
        Assert.Equal(nativeError.RetryAfterSeconds, browserError.RetryAfterSeconds);
        Assert.Equal(HttpStatusCode.TooManyRequests, nativeError.StatusCode);
        Assert.Equal(nativeError.Message, browserError.Message);
        Assert.Contains("待ってから再試行", nativeError.Message);
        Assert.Equal(1, nativeHandler.Attempts);
        Assert.Equal(1, browserHandler.Attempts);
        Assert.Null(nativeHttp.DefaultRequestHeaders.Authorization);
        Assert.Null(browserHttp.DefaultRequestHeaders.Authorization);
    }

    private sealed class Reply(int? delay) : HttpMessageHandler
    {
        public int Attempts { get; private set; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Attempts++;
            Assert.Equal("/api/v1/auth/login", request.RequestUri!.AbsolutePath);
            var response = new HttpResponseMessage(HttpStatusCode.TooManyRequests);
            if (delay.HasValue) response.Headers.RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromSeconds(delay.Value));
            return Task.FromResult(response);
        }
    }
}
