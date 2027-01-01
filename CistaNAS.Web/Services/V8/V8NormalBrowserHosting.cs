namespace CistaNAS.Web.Services.V8;

internal static class V8NormalBrowserHosting
{
    // Static public application assets only, no filesystem path from a user
    // mapped into a custom response. API, WebDAV and arbitrary fallback paths
    // are never included.
    internal static bool IsAssetRequest(HttpRequest request)
        => (HttpMethods.IsGet(request.Method) || HttpMethods.IsHead(request.Method))
        && (request.Path.StartsWithSegments("/_framework") || request.Path.StartsWithSegments("/_content")
            || request.Path.StartsWithSegments("/js") || request.Path.StartsWithSegments("/lib")
            || request.Path == "/app.css" || request.Path == "/appsettings.json"
            || request.Path == "/favicon.png" || request.Path == "/CistaNAS.Wasm.styles.css");

    internal static void MapV8NormalBrowserPages(this WebApplication app, bool existingControls = false, bool commissioningOnly = false,
        bool mixedLegacy = false)
    {
        app.MapGet("/api/v8/browser-profile", (HttpContext ctx) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            ctx.Response.Headers["X-CistaNAS-V8-Browser-Profile"] = mixedLegacy ? "prepared-mixed-strict-v1" : "prepared-normal-v1";
            if (existingControls) ctx.Response.Headers["X-CistaNAS-V8-Control-Plane"] = "existing-volume-control-v1";
            return Results.NoContent();
        });
        string[] pages = commissioningOnly ? ["/", "/login", "/volumes", "/v8-owner"] : existingControls
            ? ["/", "/login", "/volumes", "/v8-owner", "/v8-received", "/v8-enrollment", "/v8-slots"]
            : ["/", "/login", "/volumes", "/v8-owner", "/v8-received"];
        foreach (string page in pages)
            app.MapMethods(page, [HttpMethods.Get, HttpMethods.Head], (HttpContext ctx) =>
            {
                var index = app.Environment.WebRootFileProvider.GetFileInfo("index.html");
                if (!index.Exists || index.PhysicalPath is null) return Results.NotFound();
                ctx.Response.Headers.CacheControl = "no-store";
                return Results.File(index.PhysicalPath, "text/html; charset=utf-8");
            });
    }

    internal static void MapV8StandardLocalFirstSetupPages(this WebApplication app)
    {
        app.MapGet("/api/v8/browser-profile", (HttpContext ctx) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            ctx.Response.Headers["X-CistaNAS-V8-Browser-Profile"] = "standard-local-first-setup-v1";
            return Results.NoContent();
        });
        foreach (string page in new[] { "/", "/login", "/setup", "/v8-first-setup" })
            app.MapMethods(page, [HttpMethods.Get, HttpMethods.Head], (HttpContext ctx) =>
            {
                var index = app.Environment.WebRootFileProvider.GetFileInfo("index.html");
                if (!index.Exists || index.PhysicalPath is null) return Results.NotFound();
                ctx.Response.Headers.CacheControl = "no-store";
                return Results.File(index.PhysicalPath, "text/html; charset=utf-8");
            });
    }

    internal static void MapV8MixedBrowserFallback(this WebApplication app)
    {
        app.MapFallback(async ctx =>
        {
            // Legacy SPA pages are available but unknown APIs are never HTML.
            if (ctx.Request.Path.StartsWithSegments("/api") || ctx.Request.Path.StartsWithSegments("/dav")
                || !HttpMethods.IsGet(ctx.Request.Method) && !HttpMethods.IsHead(ctx.Request.Method))
            { ctx.Response.StatusCode = StatusCodes.Status404NotFound; return; }
            var index = app.Environment.WebRootFileProvider.GetFileInfo("index.html");
            if (!index.Exists || index.PhysicalPath is null) { ctx.Response.StatusCode = StatusCodes.Status404NotFound; return; }
            ctx.Response.Headers.CacheControl = "no-store";
            ctx.Response.ContentType = "text/html; charset=utf-8";
            if (HttpMethods.IsGet(ctx.Request.Method)) await ctx.Response.SendFileAsync(index.PhysicalPath, ctx.RequestAborted);
        });
    }

    internal static void UseCistaBrowserSecurityHeaders(this WebApplication app)
    {
        app.Use(async (ctx, next) =>
        {
            var headers = ctx.Response.Headers;
            headers.XContentTypeOptions = "nosniff";
            headers.XFrameOptions = "SAMEORIGIN";
            headers["Referrer-Policy"] = "strict-origin-when-cross-origin";
            headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()";
            ctx.Response.OnStarting(() =>
            {
                // 'unsafe-inline' は .NET 10 Blazor WASM が生成する <script type="importmap">（インライン）に必須。
                // ハッシュ/nonce は fingerprint でビルド毎に変わるため使えず、インライン許可が現実解。
                // 'unsafe-eval' は使わず 'wasm-unsafe-eval'（WASM ランタイム内のみ評価）で任意 JS eval を遮断。
                var csp = "base-uri 'self'; " +
                          "default-src 'self'; " +
                          "object-src 'none'; " +
                          "script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; " +
                          "style-src 'self'; " +
                          "img-src 'self' data: blob:; " +
                          "media-src 'self' blob:; " +
                          "connect-src 'self'; " +
                          "frame-ancestors 'self'; " +
                          "upgrade-insecure-requests";
                headers["Content-Security-Policy"] = csp;
                return Task.CompletedTask;
            });
            await next();
        });
    }
}
