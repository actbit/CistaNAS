using System.Net;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.WebAssembly.Http;

namespace CistaNAS.Wasm.Services;

/// <summary>Navigation hint only, never authorizes V8 or trusts a signing pin.
/// The actual V8 endpoints must independently match their exact capability.</summary>
public sealed class BrowserServingProfile(HttpClient http, NavigationManager nav)
{
    private Task<(bool Prepared, bool ExistingControls, bool Mixed)>? _prepared;
    public async Task<bool> IsPreparedNormalAsync()
    {
        var profile = await (_prepared ??= ProbeAsync());
        return profile.Prepared && !profile.Mixed;
    }
    public async Task<bool> UsesV8DefaultAsync() => (await (_prepared ??= ProbeAsync())).Prepared;
    public async Task<bool> IsMixedAsync() => (await (_prepared ??= ProbeAsync())).Mixed;
    public async Task<bool> HasExistingVolumeControlAsync() => (await (_prepared ??= ProbeAsync())).ExistingControls;

    private async Task<(bool Prepared, bool ExistingControls, bool Mixed)> ProbeAsync()
    {
        if (new Uri(nav.BaseUri).Scheme != Uri.UriSchemeHttps) return default;
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, "/api/v8/browser-profile");
            request.SetBrowserRequestOption("redirect", "error");
            request.SetBrowserRequestOption("cache", "no-store");
            request.SetBrowserRequestOption("credentials", "omit");
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            if (response.StatusCode != HttpStatusCode.NoContent || response.Headers.CacheControl?.NoStore != true
                || !response.Headers.TryGetValues("X-CistaNAS-V8-Browser-Profile", out var values)) return default;
            bool existing = response.Headers.TryGetValues("X-CistaNAS-V8-Control-Plane", out var controls)
                && controls.SequenceEqual(["existing-volume-control-v1"], StringComparer.Ordinal);
            if (values.SequenceEqual(["prepared-normal-v1"], StringComparer.Ordinal)) return (true, existing, false);
            if (values.SequenceEqual(["prepared-mixed-strict-v1"], StringComparer.Ordinal) && existing) return (true, true, true);
            return default;
        }
        catch (Exception) { return default; }
    }
}
