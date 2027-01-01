using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;

namespace CistaNAS.Web.Api;

/// <summary>Self-service initial enrollment. Contact trust is confirmed separately on clients.</summary>
internal static class V8SigningIdentityEndpoints
{
    internal static void MapV8SigningIdentity(this IEndpointRouteBuilder app, Guid deploymentId, bool readOnly = false, V8SequentialWriterDrain? writerDrain = null, bool normalReadOnly = false, bool normalLocalWriter = false, bool normalResolvedWriter = false, bool normalExistingVolumeControls = false, bool normalSignedVolumeCreation = false, string? normalVaultMode = null, bool useMetadataReadRateLimit = false, bool firstOwnerCommission = false, string? normalSignedOwnerMode = null, Func<string, string>? signedOwnerModeForAccount = null)
    {
        var routes = app.MapGroup("/api/v8/signing-identity")
            .RequireAuthorization(new AuthorizeAttribute { AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme })
            .RequireRateLimiting("api");
        if (!readOnly) V8OwnerWriteLifecycle.GuardMutations(routes, V8OwnerWriteLifecycle.Bind(app, writerDrain));

        routes.MapGet("", async (UserManager<ApplicationUser> accounts, V8SigningIdentityRegistry registry, HttpContext ctx) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            if (!ctx.Request.IsHttps) return Results.BadRequest(new { code = "v8_https_required" });
            var user = await ResolveCurrentAccountAsync(accounts, ctx);
            if (user is null) return Results.Unauthorized();
            var enrollment = await registry.ReadOwnAsync(deploymentId, user.Id, ctx.RequestAborted);
            if (firstOwnerCommission) ctx.Response.Headers["X-CistaNAS-V8-Owner-Mode"] = V8FirstOwnerCommissionServing.OwnerMode;
            else if (normalReadOnly) ctx.Response.Headers["X-CistaNAS-V8-Owner-Mode"] = V8NormalReadAdmission.OwnerMode;
            else if (normalLocalWriter) ctx.Response.Headers["X-CistaNAS-V8-Owner-Mode"] = V8NormalLocalWriteServing.OwnerMode;
            else if (normalVaultMode is not null) ctx.Response.Headers["X-CistaNAS-V8-Owner-Mode"] = normalVaultMode;
            else if (signedOwnerModeForAccount is not null) ctx.Response.Headers["X-CistaNAS-V8-Owner-Mode"] = signedOwnerModeForAccount(user.Id);
            else if (normalSignedOwnerMode is not null) ctx.Response.Headers["X-CistaNAS-V8-Owner-Mode"] = normalSignedOwnerMode;
            else if (normalSignedVolumeCreation) ctx.Response.Headers["X-CistaNAS-V8-Owner-Mode"] = "verified-normal-writer-signed-volume-control-v1";
            else if (normalExistingVolumeControls) ctx.Response.Headers["X-CistaNAS-V8-Owner-Mode"] = "verified-normal-writer-existing-control-v1";
            else if (normalResolvedWriter) ctx.Response.Headers["X-CistaNAS-V8-Owner-Mode"] = "verified-normal-writer-v1";
            return Results.Ok(new { deploymentId, userId = user.Id, enrollment });
        }).RequireRateLimiting(useMetadataReadRateLimit ? "v8-metadata-read" : "api");

        if (!readOnly) routes.MapPut("", async (V8IdentityEnrollment? request, UserManager<ApplicationUser> accounts,
            V8SigningIdentityRegistry registry, HttpContext ctx) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            if (!ctx.Request.IsHttps) return Results.BadRequest(new { code = "v8_https_required" });
            var user = await ResolveCurrentAccountAsync(accounts, ctx);
            if (user is null) return Results.Unauthorized();
            return (await registry.RegisterOwnAsync(deploymentId, user.Id, request, ctx.RequestAborted)) switch
            {
                V8EnrollmentResult.Created => Results.StatusCode(StatusCodes.Status201Created),
                V8EnrollmentResult.AlreadyRegistered => Results.NoContent(),
                V8EnrollmentResult.Conflict => Results.Conflict(new { code = "v8_signing_identity_already_registered" }),
                _ => Results.BadRequest(new { code = "v8_invalid_enrollment" }),
            };
        }).WithMetadata(new RequestSizeLimitAttribute(16 * 1024));
    }

    internal static async Task<ApplicationUser?> ResolveCurrentAccountAsync(
        UserManager<ApplicationUser> accounts, HttpContext context)
    {
        // The existing JWT name/sub are usernames, not stable database IDs.
        // Also recheck the fresh stamp here to avoid relying on any positive JWT stamp cache.
        var username = context.User.Identity?.Name;
        var stamp = context.User.FindFirst("secst")?.Value;
        if (string.IsNullOrEmpty(username) || string.IsNullOrEmpty(stamp)) return null;
        var user = await accounts.FindByNameAsync(username);
        return user is not null && string.Equals(user.SecurityStamp, stamp, StringComparison.Ordinal)
            ? user
            : null;
    }
}
