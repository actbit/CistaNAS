using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;

namespace CistaNAS.Web.Api;

// Candidate control plane. This is not a mount/data API and must not be mapped
// in the product until the V8 data path and paired recovery gate are in place.
internal static class V8SlotDeliveryEndpoints
{
    internal static void MapV8SlotDelivery(this IEndpointRouteBuilder app, Guid deploymentId, V8SequentialWriterDrain? writerDrain = null, bool readOnly = false, bool useMetadataReadRateLimit = false)
    {
        if (deploymentId == Guid.Empty) throw new ArgumentException("V8 deployment identity is required.", nameof(deploymentId));
        var routes = app.MapGroup("/api/v8").RequireRateLimiting("api")
            .RequireAuthorization(new AuthorizeAttribute { AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme });
        if (!readOnly) V8OwnerWriteLifecycle.GuardMutations(routes, V8OwnerWriteLifecycle.Bind(app, writerDrain));
        routes.MapGet("/share-targets/{slotId:guid}", async (Guid slotId, string? recipientId, HttpContext ctx,
            UserManager<ApplicationUser> accounts, V8SignedAttachmentService service) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            if (!ctx.Request.IsHttps) return Results.BadRequest(new { code = "v8_https_required" });
            var owner = await V8SigningIdentityEndpoints.ResolveCurrentAccountAsync(accounts, ctx);
            if (owner is null) return Results.Unauthorized();
            if (recipientId is not { Length: > 0 and <= 256 }) return Results.NotFound();
            var target = await service.ReadTargetAsync(deploymentId, owner.Id, recipientId, slotId, ctx.RequestAborted);
            return target is null ? Results.NotFound() : Results.Ok(target);
        });
        if (!readOnly) routes.MapPut("/owner/volumes/{volumeId:guid}/recipients/{slotId:guid}", async (Guid volumeId, Guid slotId,
            V8SignedOwnerAttachment? request, HttpContext ctx, UserManager<ApplicationUser> accounts, V8SignedAttachmentService service) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            if (!ctx.Request.IsHttps) return Results.BadRequest(new { code = "v8_https_required" });
            var owner = await V8SigningIdentityEndpoints.ResolveCurrentAccountAsync(accounts, ctx);
            if (owner is null) return Results.Unauthorized();
            return (await service.AttachAsync(deploymentId, owner.Id, volumeId, slotId, request, ctx.RequestAborted)) switch
            {
                V8AttachResult.Added => Results.StatusCode(StatusCodes.Status201Created),
                V8AttachResult.AlreadyAttached => Results.NoContent(),
                V8AttachResult.Conflict => Results.Conflict(new { code = "v8_attachment_conflict" }),
                V8AttachResult.LimitReached => Results.Conflict(new { code = "v8_slot_limit_reached" }),
                _ => Results.NotFound(),
            };
        }).WithMetadata(new RequestSizeLimitAttribute(64 * 1024));
        routes.MapGet("/receiver-slots/{slotId:guid}/received-volumes", async (Guid slotId, int? offset, int? limit,
            HttpContext ctx, UserManager<ApplicationUser> accounts, V8VolumeSlotRegistry registry) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            if (!ctx.Request.IsHttps) return Results.BadRequest(new { code = "v8_https_required" });
            var recipient = await V8SigningIdentityEndpoints.ResolveCurrentAccountAsync(accounts, ctx);
            if (recipient is null) return Results.Unauthorized();
            int start = offset ?? 0, size = limit ?? 32;
            if (slotId == Guid.Empty || start is < 0 or > 1024 || size is < 1 or > 64)
                return Results.BadRequest(new { code = "v8_received_page_invalid" });
            // Other users' and nonexistent slots are intentionally indistinguishable.
            return Results.Ok(await registry.ListReceivedHintsAsync(deploymentId, recipient.Id, slotId,
                start, size, ctx.RequestAborted));
        }).RequireRateLimiting(useMetadataReadRateLimit ? "v8-metadata-read" : "api");
        if (!readOnly) routes.MapDelete("/receiver-slots/{slotId:guid}/volumes/{volumeId:guid}", async (
            Guid slotId, Guid volumeId, int epoch, HttpContext ctx, UserManager<ApplicationUser> accounts,
            V8VolumeSlotRegistry registry) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            if (!ctx.Request.IsHttps) return Results.BadRequest(new { code = "v8_https_required" });
            var recipient = await V8SigningIdentityEndpoints.ResolveCurrentAccountAsync(accounts, ctx);
            if (recipient is null) return Results.Unauthorized();
            return await registry.RevokeOwnAttachmentAsync(deploymentId, recipient.Id, slotId, volumeId, epoch, ctx.RequestAborted)
                ? Results.NoContent() : Results.NotFound();
        });
        // Not a history listing: requires the exact current live recipient grant.
        routes.MapGet("/receiver-slots/{slotId:guid}/volumes/{volumeId:guid}/bound-policy", async (Guid slotId, Guid volumeId,
            int epoch, HttpContext ctx, UserManager<ApplicationUser> accounts, V8VolumeSlotRegistry registry) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            if (!ctx.Request.IsHttps) return Results.BadRequest(new { code = "v8_https_required" });
            var recipient = await V8SigningIdentityEndpoints.ResolveCurrentAccountAsync(accounts, ctx);
            if (recipient is null) return Results.Unauthorized();
            var registration = await registry.ReadBoundReceivedPolicyAsync(deploymentId, recipient.Id, slotId, volumeId, epoch, ctx.RequestAborted);
            return registration is null ? Results.NotFound() : Results.Ok(registration);
        }).RequireRateLimiting(useMetadataReadRateLimit ? "v8-metadata-read" : "api");
        routes.MapGet("/receiver-slots/{slotId:guid}/volumes/{volumeId:guid}/key-envelope", async (Guid slotId, Guid volumeId,
            int epoch, HttpContext ctx, UserManager<ApplicationUser> accounts, V8SignedAttachmentService service) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            if (!ctx.Request.IsHttps) return Results.BadRequest(new { code = "v8_https_required" });
            var recipient = await V8SigningIdentityEndpoints.ResolveCurrentAccountAsync(accounts, ctx);
            if (recipient is null) return Results.Unauthorized();
            var received = await service.ReadReceivedAsync(deploymentId, recipient.Id, slotId, volumeId, epoch, ctx.RequestAborted);
            return received is null ? Results.NotFound() : Results.Ok(received);
        }).RequireRateLimiting(useMetadataReadRateLimit ? "v8-metadata-read" : "api");
    }
}
