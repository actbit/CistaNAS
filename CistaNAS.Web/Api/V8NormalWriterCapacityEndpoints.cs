using System.Net;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;

namespace CistaNAS.Web.Api;

/// <summary>Explicit admitted writer-only, read-only new-file capacity hint.</summary>
internal static class V8NormalWriterCapacityEndpoints
{
    internal static void MapNormalWriterInitialCapacity(this IEndpointRouteBuilder app, Guid deployment,
        Func<AppDbContext> open, IStorageProvider objects, V8SequentialWriterDrain drain,
        bool normalTransport, V8NormalWriterAdmissionLimits? admissionLimits = null)
    {
        if (deployment == Guid.Empty || !objects.SupportsImmutableCreate)
            throw new ArgumentException("An exact admitted immutable writer deployment is required.");
        var limits = admissionLimits ?? V8NormalWriterAdmissionLimits.Default;
        var root = app.MapGroup((normalTransport ? V8PrivateDifferentialHttp.NormalResolvedRoute
            : V8PrivateDifferentialHttp.ResolvedRoute) + V8SequentialReplacementHttp.ResolvedVolumeRoutePattern)
            .RequireAuthorization(new AuthorizeAttribute { AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme });
        if (normalTransport) root.RequireRateLimiting("v8-transfer");
        root.MapGet("/initial-capacity", async Task<IResult> (HttpContext http, CancellationToken ct) =>
        {
            http.Response.Headers.CacheControl = "no-store";
            if (!http.Request.IsHttps || !normalTransport && !IPAddress.IsLoopback(http.Connection.RemoteIpAddress ?? IPAddress.None)
                || !await V8ResolvedOwnerRequest.TryBindAsync(http, deployment, open))
                return Results.NotFound();
            using var lease = drain.TryEnter();
            if (lease is null) return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            var scope = V8ResolvedOwnerRequest.Get(http);
            if (scope.File.FileId != Guid.Empty) return Results.NotFound();
            await using var db = open();
            try
            {
                int slots = await new V8InitialOverlayStore(db, objects, scope.Pin,
                    limits.Overlay, normalTransport ? limits.Sequential : null).ReadAvailableInitialRootsAsync(scope.File,
                    limits.Sequential, ct);
                return Results.Ok(new V8OwnerWriterInitialCapacity(normalTransport
                    ? V8OwnerWriterInitialCapacity.NormalProtocol : V8OwnerWriterInitialCapacity.LocalProtocol,
                    new(scope.File.DeploymentId, scope.File.VolumeId, scope.Pin.UserId, 8, scope.File.KeyEpoch),
                    limits.Sequential.MaxStreamedInitialRoots, slots,
                    limits.Overlay.MaxPlainLength));
            }
            catch (InvalidDataException) { return Results.Conflict(); }
        });
    }
}
