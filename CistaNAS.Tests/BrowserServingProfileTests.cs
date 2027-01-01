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
    [InlineData("standard-mixed-existing-v1", false, true, false, true)]
    [InlineData("standard-mixed-signed-create-v1", false, true, false, true)]
    [InlineData("standard-mixed-signed-create-v1", true, false, false, false)]
    [InlineData("standard-mixed-signed-create-control-v1", true, true, false, true)]
    [InlineData("standard-mixed-signed-create-control-v1", false, false, false, false)]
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
        Assert.Equal(v8Default && (mode == "prepared-mixed-strict-v1" || mode == "standard-mixed-signed-create-v1" || mode == "standard-mixed-signed-create-control-v1"), await profile.HasSignedVolumeCreationAsync());
        Assert.Equal(v8Default, await profile.IsCreationProfileKnownAsync());
        Assert.Equal(1, handler.Calls);
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public async Task FirstSetupProfileIsNavigationOnlyAndRequiresExactMarker(bool controls, bool expected)
    {
        using var handler = new Handler("standard-local-first-setup-v1", controls);
        using var http = new HttpClient(handler) { BaseAddress = new Uri("https://test.example/") };
        var profile = new BrowserServingProfile(http, new Nav());
        Assert.Equal(expected, await profile.IsFirstSetupAsync());
        Assert.Equal(expected, await profile.IsCreationProfileKnownAsync());
        Assert.False(await profile.HasSignedVolumeCreationAsync());
        Assert.False(await profile.HasExistingVolumeControlAsync());
        Assert.False(await profile.IsMixedAsync());
        Assert.False(await profile.UsesV8DefaultAsync());
        Assert.Equal(1, handler.Calls);
    }

    [Fact]
    public async Task UnknownProbeCannotEnableLegacyCreationAndMixedCannotSilentlyDowngrade()
    {
        using var wire = new Responses(
            () => new(HttpStatusCode.ServiceUnavailable),
            () => new(HttpStatusCode.NotFound),
            () =>
            {
                var response = new HttpResponseMessage(HttpStatusCode.NoContent);
                response.Headers.CacheControl = new() { NoStore = true };
                response.Headers.Add("X-CistaNAS-V8-Browser-Profile", "prepared-mixed-strict-v1");
                response.Headers.Add("X-CistaNAS-V8-Control-Plane", "existing-volume-control-v1");
                return response;
            },
            () => new(HttpStatusCode.NotFound));
        using var http = new HttpClient(wire) { BaseAddress = new Uri("https://test.example/") };
        var profile = new BrowserServingProfile(http, new Nav());
        Assert.False(await profile.IsCreationProfileKnownAsync());
        Assert.False(await profile.UsesV8DefaultAsync());
        profile.Invalidate();
        Assert.True(await profile.IsCreationProfileKnownAsync()); // explicitly old server
        Assert.False(await profile.UsesV8DefaultAsync());
        profile.Invalidate();
        Assert.True(await profile.IsCreationProfileKnownAsync());
        Assert.True(await profile.IsMixedAsync());
        profile.Invalidate();
        Assert.False(await profile.IsCreationProfileKnownAsync()); // no silent fallback
    }

    private sealed class Responses(params Func<HttpResponseMessage>[] responses) : HttpMessageHandler
    {
        private int _index;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
            => Task.FromResult(responses[_index++]());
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
