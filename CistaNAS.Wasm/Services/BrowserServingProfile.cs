using System.Net;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.WebAssembly.Http;

namespace CistaNAS.Wasm.Services;

/// <summary>Navigation hint only, never authorizes V8 or trusts a signing pin.
/// The actual V8 endpoints must independently match their exact capability.</summary>
public sealed class BrowserServingProfile(HttpClient http, NavigationManager nav)
{
    private Task<bool>? _prepared;
    public Task<bool> IsPreparedNormalAsync() => _prepared ??= ProbeAsync();

    private async Task<bool> ProbeAsync()
    {
        if (new Uri(nav.BaseUri).Scheme != Uri.UriSchemeHttps) return false;
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, "/api/v8/browser-profile");
            request.SetBrowserRequestOption("redirect", "error");
            request.SetBrowserRequestOption("cache", "no-store");
            request.SetBrowserRequestOption("credentials", "omit");
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            return response.StatusCode == HttpStatusCode.NoContent && response.Headers.CacheControl?.NoStore == true
                && response.Headers.TryGetValues("X-CistaNAS-V8-Browser-Profile", out var values)
                && values.SequenceEqual(["prepared-normal-v1"], StringComparer.Ordinal);
        }
        catch (Exception) { return false; }
    }
}
