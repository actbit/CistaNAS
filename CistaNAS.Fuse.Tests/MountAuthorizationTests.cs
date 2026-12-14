using System.Net;

namespace CistaNAS.Fuse.Tests;

public sealed class MountAuthorizationTests
{
    [Fact]
    public async Task RejectedMountSessionReportsOnceAndReturnsPermissionError()
    {
        var notices = new List<string>();
        var authorization = new MountAuthorizationHandler(new StatusHandler(HttpStatusCode.Unauthorized), notices.Add);
        using var client = new HttpClient(authorization);
        var url = new Uri("https://unit.test");

        // During initial login, let the API client handle HTTP authentication errors.
        using var login = await client.GetAsync(url);
        Assert.Equal(HttpStatusCode.Unauthorized, login.StatusCode);
        Assert.Empty(notices);

        authorization.BeginMountedRequests();
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => client.GetAsync(url));
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => client.GetAsync(url));
        Assert.Equal([MountAuthorizationHandler.SessionRejected], notices);
    }

    [Theory]
    [InlineData(HttpStatusCode.Forbidden)]
    [InlineData(HttpStatusCode.ServiceUnavailable)]
    public async Task OtherResponsesAreNotReportedAsExpiredSessions(HttpStatusCode status)
    {
        var notices = new List<string>();
        var authorization = new MountAuthorizationHandler(new StatusHandler(status), notices.Add);
        using var client = new HttpClient(authorization);
        authorization.BeginMountedRequests();

        using var response = await client.GetAsync("https://unit.test");
        Assert.Equal(status, response.StatusCode);
        Assert.Empty(notices);
    }

    private sealed class StatusHandler(HttpStatusCode status) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
            => Task.FromResult(new HttpResponseMessage(status));
    }
}
