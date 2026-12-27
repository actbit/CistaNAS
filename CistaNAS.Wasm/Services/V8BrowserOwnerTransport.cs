using CistaNAS.Client.Api;
using CistaNAS.Wasm.Auth;
using System.Net;
using Microsoft.AspNetCore.Components.WebAssembly.Http;

namespace CistaNAS.Wasm.Services;

// A dedicated per-login browser wire for the common V8 verifier. Browser fetch
// redirect handling is explicit: never forward a V8 bearer to a redirect,
// use ambient cookies, or allow a stale browser/network cache.
internal static class V8BrowserOwnerTransport
{
    internal static CistaNasV8SigningIdentityClient Open(Uri origin, string token, WasmAuthStateProvider auth, long version)
        => new(origin, token, new BrowserOwnerHandler(auth, token, version) { InnerHandler = new HttpClientHandler() });

    private sealed class BrowserOwnerHandler(WasmAuthStateProvider auth, string token, long version) : DelegatingHandler
    {
        private bool Current => auth.IsLoggedIn && auth.AuthenticationVersion == version && auth.Token == token;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (!Current) throw new OperationCanceledException("The browser V8 login changed.");
            request.SetBrowserRequestOption("redirect", "error");
            request.SetBrowserRequestOption("credentials", "omit");
            request.SetBrowserRequestOption("cache", "no-store");
            request.SetBrowserResponseStreamingEnabled(true);
            var response = await base.SendAsync(request, ct);
            if (response.StatusCode == HttpStatusCode.Unauthorized && Current)
            {
                response.Dispose();
                await auth.LogoutAsync();
                throw new OperationCanceledException("The browser V8 login is no longer authorized.");
            }
            if (!Current || ct.IsCancellationRequested)
            {
                response.Dispose();
                throw new OperationCanceledException("The browser V8 login changed.");
            }
            return response;
        }
    }
}
