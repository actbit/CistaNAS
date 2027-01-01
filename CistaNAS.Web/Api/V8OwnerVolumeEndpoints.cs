using System.Text.Json.Serialization;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;

namespace CistaNAS.Web.Api;

// Candidate owner control plane only. Do not map in Program until V8 chunk I/O,
// backup/restore, signed attachment and supported client mount are ready.
internal static class V8OwnerVolumeEndpoints
{
    private const string Route = "/api/v8/owner/volumes";

    [JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
    internal sealed record CreateOwnerVolume(V8OwnerPasswordWrap PasswordWrap);

    internal static void MapV8OwnerVolumes(this IEndpointRouteBuilder app, Guid deploymentId, bool readOnly = false, V8SequentialWriterDrain? writerDrain = null, bool normalReadOnly = false, bool normalLocalWriter = false, bool normalResolvedWriter = false, bool normalExistingVolumeControls = false, V8NormalWriteServing? dynamicWriter = null, bool useMetadataReadRateLimit = false, V8FirstOwnerCommissionServing? firstCommission = null, V8StandardLocalServing? standardWriter = null)
    {
        if (deploymentId == Guid.Empty)
            throw new ArgumentException("A stable V8 deployment identity is required.", nameof(deploymentId));
        if (firstCommission is not null && (!readOnly || dynamicWriter is not null || writerDrain != firstCommission.Drain || deploymentId != firstCommission.DeploymentId))
            throw new InvalidOperationException("First-owner commissioning requires its isolated signed-only route and drain.");
        if (standardWriter is not null && (!readOnly || dynamicWriter is not null || firstCommission is not null
            || writerDrain != standardWriter.Drain || deploymentId != standardWriter.DeploymentId))
            throw new InvalidOperationException("The standard local owner mode requires the exact admitted, signed-only owner route.");
        var routes = app.MapGroup(Route)
            .RequireAuthorization(new AuthorizeAttribute { AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme })
            .RequireRateLimiting("api");
        if (!readOnly || dynamicWriter is { DynamicSignedVolumeCreation: true } || firstCommission is not null
            || standardWriter is { DynamicSignedVolumeCreation: true })
            V8OwnerWriteLifecycle.GuardMutations(routes, V8OwnerWriteLifecycle.Bind(app, writerDrain));

        routes.MapMethods("/capability", [HttpMethods.Head], async (UserManager<ApplicationUser> accounts,
            V8SigningIdentityRegistry signing, HttpContext ctx) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            if (!ctx.Request.IsHttps) return Results.BadRequest();
            var owner = await V8SigningIdentityEndpoints.ResolveCurrentAccountAsync(accounts, ctx);
            if (owner is null) return Results.Unauthorized();
            if (firstCommission is not null && firstCommission.FindPinnedOwner(owner.Id) is null) return Results.NotFound();
            if (await signing.ReadOwnAsync(deploymentId, owner.Id, ctx.RequestAborted) is null)
                return Results.NotFound();
            ctx.Response.Headers["X-CistaNAS-V8-Owner-Capability"] = "owner-volumes-v1";
            if (firstCommission is not null) ctx.Response.Headers["X-CistaNAS-V8-Owner-Mode"] = V8FirstOwnerCommissionServing.OwnerMode;
            else if (standardWriter is not null) ctx.Response.Headers["X-CistaNAS-V8-Owner-Mode"] = standardWriter.OwnerModeForAccount(owner.Id);
            else if (normalReadOnly) ctx.Response.Headers["X-CistaNAS-V8-Owner-Mode"] = V8NormalReadAdmission.OwnerMode;
            else if (normalLocalWriter) ctx.Response.Headers["X-CistaNAS-V8-Owner-Mode"] = V8NormalLocalWriteServing.OwnerMode;
            else if (dynamicWriter?.VaultOwnerMode is { } vaultMode) ctx.Response.Headers["X-CistaNAS-V8-Owner-Mode"] = vaultMode;
            else if (dynamicWriter?.SignedOwnerMode is { } signedMode) ctx.Response.Headers["X-CistaNAS-V8-Owner-Mode"] = signedMode;
            else if (normalExistingVolumeControls) ctx.Response.Headers["X-CistaNAS-V8-Owner-Mode"] = "verified-normal-writer-existing-control-v1";
            else if (normalResolvedWriter) ctx.Response.Headers["X-CistaNAS-V8-Owner-Mode"] = "verified-normal-writer-v1";
            return Results.NoContent();
        }).RequireRateLimiting(useMetadataReadRateLimit ? "v8-metadata-read" : "api");

        // Discovery IDs are hints only; selecting an ID still requires a scoped read and local unlock.
        routes.MapGet("", async (Guid? after, int? limit, UserManager<ApplicationUser> accounts,
            V8SigningIdentityRegistry signing, V8VolumeBootstrap bootstrap, HttpContext ctx) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            if (!ctx.Request.IsHttps) return Results.BadRequest(new { code = "v8_https_required" });
            var owner = await V8SigningIdentityEndpoints.ResolveCurrentAccountAsync(accounts, ctx);
            if (owner is null) return Results.Unauthorized();
            if (after == Guid.Empty || limit is < 1 or > V8VolumeBootstrap.OwnerPageLimit)
                return Results.BadRequest(new { code = "v8_invalid_owner_volume_page" });
            if (firstCommission is not null && firstCommission.FindPinnedOwner(owner.Id) is null) return Results.NotFound();
            if (await signing.ReadOwnAsync(deploymentId, owner.Id, ctx.RequestAborted) is null)
                return Results.NotFound();
            var page = await bootstrap.ListOwnAsync(deploymentId, owner.Id, after,
                limit ?? V8VolumeBootstrap.OwnerPageLimit, ctx.RequestAborted);
            return Results.Ok(new { deploymentId, ownerId = owner.Id, volumeIds = page.VolumeIds, nextAfter = page.NextAfter });
        }).RequireRateLimiting(useMetadataReadRateLimit ? "v8-metadata-read" : "api");

        if (!readOnly) routes.MapPut("/{volumeId:guid}", async (Guid volumeId, CreateOwnerVolume? request,
            UserManager<ApplicationUser> accounts, V8SigningIdentityRegistry signing,
            V8VolumeBootstrap bootstrap, HttpContext ctx) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            if (!ctx.Request.IsHttps) return Results.BadRequest(new { code = "v8_https_required" });
            var owner = await V8SigningIdentityEndpoints.ResolveCurrentAccountAsync(accounts, ctx);
            if (owner is null) return Results.Unauthorized();
            if (volumeId == Guid.Empty || !V8OwnerPasswordBootstrap.HasSupportedWrap(request?.PasswordWrap))
                return Results.BadRequest(new { code = "v8_invalid_volume_bootstrap" });
            if (firstCommission is not null && firstCommission.FindPinnedOwner(owner.Id) is null) return Results.NotFound();
            if (await signing.ReadOwnAsync(deploymentId, owner.Id, ctx.RequestAborted) is null)
                return Results.Conflict(new { code = "v8_signing_identity_required" });

            return (await bootstrap.CreateAsync(deploymentId, owner.Id, volumeId, request!.PasswordWrap,
                ctx.RequestAborted)) switch
            {
                V8BootstrapResult.Created => Results.Created($"{Route}/{volumeId:D}", value: null),
                V8BootstrapResult.AlreadyCreated => Results.NoContent(),
                V8BootstrapResult.Conflict => Results.Conflict(new { code = "v8_volume_id_unavailable" }),
                _ => Results.BadRequest(new { code = "v8_invalid_volume_bootstrap" }),
            };
        }).WithMetadata(new RequestSizeLimitAttribute(8 * 1024));

        // Separate signed-only route: the legacy password-wrap-only PUT remains absent in normal mode.
        if (dynamicWriter is { DynamicSignedVolumeCreation: true } || firstCommission is not null
            || standardWriter is { DynamicSignedVolumeCreation: true })
        {
            routes.MapPut("/{volumeId:guid}/signed-creation", async (Guid volumeId, V8SignedOwnerVolumeBootstrap? request,
                UserManager<ApplicationUser> accounts, V8VolumeBootstrap bootstrap, HttpContext ctx) =>
            {
                ctx.Response.Headers.CacheControl = "no-store";
                if (!ctx.Request.IsHttps) return Results.BadRequest(new { code = "v8_https_required" });
                var owner = await V8SigningIdentityEndpoints.ResolveCurrentAccountAsync(accounts, ctx);
                if (owner is null) return Results.Unauthorized();
                if ((firstCommission?.FindPinnedOwner(owner.Id) ?? dynamicWriter?.FindPinnedOwner(owner.Id)
                    ?? standardWriter?.FindPinnedOwner(owner.Id)) is null) return Results.NotFound();
                var created = firstCommission is not null
                    ? await firstCommission.CreateSignedVolumeAsync(bootstrap, owner.Id, volumeId, request, ctx.RequestAborted)
                    : standardWriter is not null
                        ? await standardWriter.CreateSignedVolumeAsync(bootstrap, owner.Id, volumeId, request, ctx.RequestAborted)
                        : await dynamicWriter!.CreateSignedVolumeAsync(bootstrap, owner.Id, volumeId, request, ctx.RequestAborted);
                return created switch
                {
                    V8BootstrapResult.Created => Results.Created($"{Route}/{volumeId:D}/signed-creation", value: null),
                    V8BootstrapResult.AlreadyCreated => Results.NoContent(),
                    V8BootstrapResult.Conflict => Results.Conflict(new { code = "v8_volume_id_unavailable" }),
                    _ => Results.BadRequest(new { code = "v8_invalid_volume_bootstrap" }),
                };
            }).WithMetadata(new RequestSizeLimitAttribute(8 * 1024));
        }
        if (dynamicWriter is { DynamicSignedVolumeCreation: true } || firstCommission is not null || standardWriter is not null)
        {
            routes.MapGet("/{volumeId:guid}/signed-creation", async (Guid volumeId,
                UserManager<ApplicationUser> accounts, V8VolumeBootstrap bootstrap, HttpContext ctx) =>
            {
                ctx.Response.Headers.CacheControl = "no-store";
                if (!ctx.Request.IsHttps) return Results.BadRequest();
                var owner = await V8SigningIdentityEndpoints.ResolveCurrentAccountAsync(accounts, ctx);
                if (owner is null) return Results.Unauthorized();
                var pin = firstCommission?.FindPinnedOwner(owner.Id) ?? dynamicWriter?.FindPinnedOwner(owner.Id)
                    ?? standardWriter?.FindPinnedOwner(owner.Id);
                if (pin is null) return Results.NotFound();
                var signed = await bootstrap.ReadVerifiedCreationAsync(deploymentId, volumeId, pin, ctx.RequestAborted);
                return signed is null ? Results.NotFound() : Results.Ok(signed);
            }).RequireRateLimiting(useMetadataReadRateLimit ? "v8-metadata-read" : "api");
        }

        routes.MapGet("/{volumeId:guid}", async (Guid volumeId, UserManager<ApplicationUser> accounts,
            V8VolumeBootstrap bootstrap, HttpContext ctx) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            if (!ctx.Request.IsHttps) return Results.BadRequest(new { code = "v8_https_required" });
            var owner = await V8SigningIdentityEndpoints.ResolveCurrentAccountAsync(accounts, ctx);
            if (owner is null) return Results.Unauthorized();
            if (firstCommission is not null && firstCommission.FindPinnedOwner(owner.Id) is null) return Results.NotFound();
            var wrap = await bootstrap.ReadOwnAsync(deploymentId, owner.Id, volumeId, ctx.RequestAborted);
            return wrap is null ? Results.NotFound() : Results.Ok(new
            {
                scope = new V8OwnerBootstrapScope(deploymentId, volumeId, owner.Id,
                    V8OwnerPasswordBootstrap.ProtocolVersion, V8OwnerPasswordBootstrap.InitialKeyEpoch),
                passwordWrap = wrap,
            });
        }).RequireRateLimiting(useMetadataReadRateLimit ? "v8-metadata-read" : "api");
    }
}
