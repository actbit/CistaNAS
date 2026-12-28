using System.Net;
using CistaNAS.Wasm.Services;
using Microsoft.AspNetCore.Components;

namespace CistaNAS.Tests;

public sealed class BrowserServingProfileTests
{
    [Theory]
    [InlineData("prepared-normal-v1", true, true, true, false)]
    [InlineData("prepared-normal-v1", false, true, true, false)]
    [InlineData("prepared-mixed-strict-v1", true, true, false, true)]
    [InlineData("prepared-mixed-strict-v1", false, false, false, false)]
    [InlineData("future-profile", true, false, false, false)]
    public async Task OnlyExplicitMixedProfileDefaultsV8WithoutHidingLegacy(string mode, bool controls,
        bool v8Default, bool exclusive, bool mixed)
    {
        using var handler = new Handler(mode, controls);
        using var http = new HttpClient(handler) { BaseAddress = new Uri("https://test.example/") };
        var profile = new BrowserServingProfile(http, new Nav());
        Assert.Equal(v8Default, await profile.UsesV8DefaultAsync());
        Assert.Equal(exclusive, await profile.IsPreparedNormalAsync());
        Assert.Equal(mixed, await profile.IsMixedAsync());
        Assert.Equal(v8Default && controls, await profile.HasExistingVolumeControlAsync());
        Assert.Equal(1, handler.Calls);
    }

    private sealed class Nav : NavigationManager
    {
        public Nav() => Initialize("https://test.example/", "https://test.example/");
        protected override void NavigateToCore(string uri, bool forceLoad) { }
    }
    private sealed class Handler(string mode, bool controls) : HttpMessageHandler
    {
        public int Calls;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Calls++;
            Assert.Equal(new Uri("https://test.example/api/v8/browser-profile"), request.RequestUri);
            Assert.Null(request.Headers.Authorization);
            var response = new HttpResponseMessage(HttpStatusCode.NoContent);
            response.Headers.CacheControl = new() { NoStore = true };
            response.Headers.Add("X-CistaNAS-V8-Browser-Profile", mode);
            if (controls) response.Headers.Add("X-CistaNAS-V8-Control-Plane", "existing-volume-control-v1");
            return Task.FromResult(response);
        }
    }
}
