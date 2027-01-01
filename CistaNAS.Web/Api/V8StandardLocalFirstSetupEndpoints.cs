using System.Text.Json.Serialization;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Models;
using CistaNAS.Web.Services;
using CistaNAS.Web.Services.V8;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;

namespace CistaNAS.Web.Api;

internal static class V8StandardLocalFirstSetupEndpoints
{
    [JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
    internal sealed record FirstSignedCreation(V8IdentityEnrollment Enrollment, V8SignedOwnerVolumeBootstrap Volume);

    internal static void MapV8StandardLocalFirstSetup(this WebApplication app, V8StandardLocalFirstSetupServing setup)
    {
        var account = app.MapGroup("/api/v1");
        ApiEndpoints.MapLogin(account);
        account.MapGet("/auth/has-users", async (AccountService accounts, HttpContext ctx) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            return Results.Ok(new { hasUsers = await accounts.HasAnyUsersAsync() });
        }).AllowAnonymous().RequireRateLimiting("auth");
        // The setup host itself is explicit, loopback-only and TLS protected.
        // This route disappears entirely once an independent owner pin is set.
        if (setup.CanSetupAccount)
            account.MapPost("/auth/setup", async (SetupRequest req, AccountService accounts, HttpContext ctx) =>
            {
                ctx.Response.Headers.CacheControl = "no-store";
                if (await accounts.HasAnyUsersAsync()) return Results.Conflict();
                await accounts.CreateInitialAdminAsync(req.Username, req.Password);
                return Results.Ok();
            }).AllowAnonymous().RequireRateLimiting("auth").WithMetadata(new RequestSizeLimitAttribute(8 * 1024));
        account.MapGet("/volumes", async (UserManager<ApplicationUser> accounts, HttpContext ctx) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            if (await V8SigningIdentityEndpoints.ResolveCurrentAccountAsync(accounts, ctx) is null) return Results.Unauthorized();
            return Results.Ok(Array.Empty<object>());
        }).RequireAuthorization(new AuthorizeAttribute { AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme }).RequireRateLimiting("api");

        // Read stable deployment and account ID without persisting any new key.
        app.MapV8SigningIdentity(setup.DeploymentId, readOnly: true, normalSignedOwnerMode: V8StandardLocalFirstSetupServing.OwnerMode);
        if (!setup.CanSetupAccount)
        {
            app.MapPut("/api/v8/owner/volumes/{volumeId:guid}/first-signed-creation", async (Guid volumeId,
                FirstSignedCreation? request, UserManager<ApplicationUser> accounts,
                V8VolumeBootstrap bootstrap, HttpContext ctx) =>
            {
                ctx.Response.Headers.CacheControl = "no-store";
                var owner = await V8SigningIdentityEndpoints.ResolveCurrentAccountAsync(accounts, ctx);
                if (owner is null) return Results.Unauthorized();
                if (!await accounts.IsInRoleAsync(owner, "admin")) return Results.NotFound();
                return (await setup.CreateFirstAsync(bootstrap, owner.Id, volumeId, request?.Enrollment,
                    request?.Volume, ctx.RequestAborted)) switch
                {
                    V8BootstrapResult.Created => Results.Created($"/api/v8/owner/volumes/{volumeId:D}/first-signed-creation", value: null),
                    V8BootstrapResult.AlreadyCreated => Results.NoContent(),
                    V8BootstrapResult.Conflict => Results.Conflict(new { code = "v8_first_volume_unavailable" }),
                    _ => Results.BadRequest(new { code = "v8_invalid_first_volume" }),
                };
            }).RequireAuthorization(new AuthorizeAttribute { AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme })
                .RequireRateLimiting("api").WithMetadata(new RequestSizeLimitAttribute(24 * 1024));
            app.MapGet("/api/v8/owner/volumes/{volumeId:guid}/first-signed-creation", async (Guid volumeId,
                UserManager<ApplicationUser> accounts, V8VolumeBootstrap bootstrap,
                V8SigningIdentityRegistry signing, HttpContext ctx) =>
            {
                ctx.Response.Headers.CacheControl = "no-store";
                var owner = await V8SigningIdentityEndpoints.ResolveCurrentAccountAsync(accounts, ctx);
                if (owner is null) return Results.Unauthorized();
                if (!await accounts.IsInRoleAsync(owner, "admin")) return Results.NotFound();
                var signed = await setup.ReadFirstAsync(bootstrap, owner.Id, volumeId, ctx.RequestAborted);
                if (signed is null) return Results.NotFound();
                var enrollment = await signing.ReadOwnAsync(setup.DeploymentId, owner.Id, ctx.RequestAborted);
                if (enrollment is null) return Results.NotFound();
                ctx.Response.Headers["X-CistaNAS-V8-Owner-Mode"] = V8StandardLocalFirstSetupServing.OwnerMode;
                return Results.Ok(new FirstSignedCreation(enrollment, signed));
            }).RequireAuthorization(new AuthorizeAttribute { AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme })
                .RequireRateLimiting("api");
        }
    }
}
