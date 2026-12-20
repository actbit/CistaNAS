using CistaNAS.Mobile.Core.Services;
using Xunit;

namespace CistaNAS.Tests;

public sealed class MobileV8EnrollmentSessionTests
{
    [Fact]
    public void RequiresAuthenticatedHttpsOrigin()
    {
        using var api = new ApiSession();
        Assert.Null(api.OpenV8EnrollmentSession());
        api.ConfigureServer("http://nas.example:8000");
        api.SetToken("test-token");
        Assert.Null(api.OpenV8EnrollmentSession());
        api.ConfigureServer("https://nas.example:8443");
        Assert.Null(api.OpenV8EnrollmentSession());
        api.SetToken("test-token");
        using var enroll = Assert.IsType<V8EnrollmentSession>(api.OpenV8EnrollmentSession());
        Assert.Equal(new Uri("https://nas.example:8443/"), enroll.Origin);
    }

    [Theory]
    [InlineData("endpoint")]
    [InlineData("jwt")]
    [InlineData("logout")]
    public async Task InvalidatesBoundClientWhenAuthenticationChanges(string change)
    {
        using var api = new ApiSession();
        api.ConfigureServer("https://old.example");
        api.SetToken("old-token");
        using var enroll = Assert.IsType<V8EnrollmentSession>(api.OpenV8EnrollmentSession());
        if (change == "endpoint") api.ConfigureServer("https://next.example");
        else if (change == "jwt") api.SetToken("new-token");
        else api.ClearToken();

        Assert.Equal(new Uri("https://old.example/"), enroll.Origin);
        Assert.True(enroll.Cancellation.IsCancellationRequested);
        Assert.Throws<OperationCanceledException>(enroll.EnsureCurrent);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => enroll.Client.GetOwnAsync());
    }
}
