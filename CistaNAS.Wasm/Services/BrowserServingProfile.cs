using System.Net;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.WebAssembly.Http;

namespace CistaNAS.Wasm.Services;

/// <summary>Navigation hint only, never authorizes V8 or trusts a signing pin.
/// The actual V8 endpoints must independently match their exact capability.</summary>
public sealed class BrowserServingProfile(HttpClient http, NavigationManager nav)
{
    private Task<(bool Prepared, bool ExistingControls, bool SignedCreation, bool Mixed, bool Known, bool FirstSetup)>? _prepared;
    private bool _observedPrepared; // Same-origin, in-memory only; never silently downgrade.
    public async Task<bool> IsPreparedNormalAsync()
    {
        var profile = await (_prepared ??= ProbeAsync());
        return profile.Prepared && !profile.Mixed;
    }
    public async Task<bool> UsesV8DefaultAsync() => (await (_prepared ??= ProbeAsync())).Prepared;
    public async Task<bool> IsMixedAsync() => (await (_prepared ??= ProbeAsync())).Mixed;
    public async Task<bool> HasExistingVolumeControlAsync() => (await (_prepared ??= ProbeAsync())).ExistingControls;
    public async Task<bool> HasSignedVolumeCreationAsync() => (await (_prepared ??= ProbeAsync())).SignedCreation;
    public async Task<bool> IsCreationProfileKnownAsync() => (await (_prepared ??= ProbeAsync())).Known;
    public async Task<bool> IsFirstSetupAsync() => (await (_prepared ??= ProbeAsync())).FirstSetup;
    public void Invalidate() => _prepared = null;

    private async Task<(bool Prepared, bool ExistingControls, bool SignedCreation, bool Mixed, bool Known, bool FirstSetup)> ProbeAsync()
    {
        if (new Uri(nav.BaseUri).Scheme != Uri.UriSchemeHttps) return (false, false, false, false, true, false);
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, "/api/v8/browser-profile");
            request.SetBrowserRequestOption("redirect", "error");
            request.SetBrowserRequestOption("cache", "no-store");
            request.SetBrowserRequestOption("credentials", "omit");
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            // Explicitly absent legacy endpoint (including the old SPA fallback)
            // is different from a failed or unknown capability probe.
            if (response.StatusCode == HttpStatusCode.NotFound
                || response.StatusCode == HttpStatusCode.OK && string.Equals(response.Content.Headers.ContentType?.MediaType, "text/html", StringComparison.OrdinalIgnoreCase))
                return _observedPrepared ? default : (false, false, false, false, true, false);
            if (response.StatusCode != HttpStatusCode.NoContent || response.Headers.CacheControl?.NoStore != true
                || !response.Headers.TryGetValues("X-CistaNAS-V8-Browser-Profile", out var values)) return default;
            bool hasControls = response.Headers.TryGetValues("X-CistaNAS-V8-Control-Plane", out var controls);
            bool existing = hasControls && controls!.SequenceEqual(["existing-volume-control-v1"], StringComparer.Ordinal);
            if (values.SequenceEqual(["prepared-normal-v1"], StringComparer.Ordinal))
            { _observedPrepared = true; return (true, existing, false, false, true, false); }
            if (values.SequenceEqual(["prepared-mixed-strict-v1"], StringComparer.Ordinal) && existing)
            { _observedPrepared = true; return (true, true, true, true, true, false); }
            if (values.SequenceEqual(["standard-mixed-existing-v1"], StringComparer.Ordinal) && !existing)
            { _observedPrepared = true; return (true, false, false, true, true, false); }
            if (values.SequenceEqual(["standard-mixed-signed-create-v1"], StringComparer.Ordinal) && !existing)
            { _observedPrepared = true; return (true, false, true, true, true, false); }
            if (values.SequenceEqual(["standard-mixed-signed-create-control-v1"], StringComparer.Ordinal) && existing)
            { _observedPrepared = true; return (true, true, true, true, true, false); }
            if (values.SequenceEqual(["standard-local-first-setup-v1"], StringComparer.Ordinal) && !hasControls)
            { _observedPrepared = true; return (false, false, false, false, true, true); }
            return default;
        }
        catch (Exception) { return default; }
    }
}
