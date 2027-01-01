using System.Text.Json.Serialization;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;

namespace CistaNAS.Web.Api;

/// <summary>Metadata-only consent. Never exchanges passwords, envelopes, or unlock state.</summary>
internal static class V8PasswordVaultConsentEndpoints
{
    internal const string Path = "/api/v8/password-vault/consent";

    internal static void MapConfiguredV8PasswordVault(this IEndpointRouteBuilder app, V8Options options, V8SequentialWriterDrain? writerDrain = null)
    {
        if (!options.PasswordVaultEnabled)
            return;

        var shared = writerDrain ?? new V8SequentialWriterDrain();
        app.MapV8PasswordVaultConsent(options.DeploymentId, shared);
        app.MapV8PasswordVaultEnvelope(options.DeploymentId, shared);
    }

    internal static void MapVerifiedV8PasswordVault(this IEndpointRouteBuilder app, Guid deploymentId, V8SequentialWriterDrain drain,
        V8PostgreSqlWriterAdmission.State active, string mode)
    {
        if (active.DeploymentId != deploymentId || active.WriterId is null) throw new InvalidOperationException("Exact active vault claim required.");
        app.MapV8PasswordVaultConsent(deploymentId, drain, active, mode);
        app.MapV8PasswordVaultEnvelope(deploymentId, drain, active);
    }

    internal static void MapStandardV8PasswordVault(this IEndpointRouteBuilder app, V8StandardLocalServing writer)
    {
        if (writer.Claim.Active.WriterId is null) throw new InvalidOperationException("Exact active standard vault claim required.");
        app.MapV8PasswordVaultConsent(writer.DeploymentId, writer.Drain, modeForAccount: writer.OwnerModeForAccount);
        app.MapV8PasswordVaultEnvelope(writer.DeploymentId, writer.Drain, strictStandard: true);
    }

    private static void MapV8PasswordVaultConsent(this IEndpointRouteBuilder app, Guid deploymentId, V8SequentialWriterDrain writerDrain,
        V8PostgreSqlWriterAdmission.State? active = null, string? mode = null, Func<string, string>? modeForAccount = null)
    {
        if (deploymentId == Guid.Empty)
            throw new ArgumentException("A configured V8 deployment is required.", nameof(deploymentId));

        var routes = app.MapGroup(Path)
            .RequireAuthorization(new AuthorizeAttribute { AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme })
            .RequireRateLimiting("api");
        V8OwnerWriteLifecycle.GuardMutations(routes, V8OwnerWriteLifecycle.Bind(app, writerDrain));

        routes.MapGet("", async (HttpContext ctx, UserManager<ApplicationUser> users, V8PasswordVaultStore store) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            var account = await V8PasswordVaultAccount.ResolveAsync(true, deploymentId, ctx, users);
            if (account is null) return Results.Unauthorized();
            var consent = await store.ReadConsentAsync(account, ctx.RequestAborted);
            string? authenticatedMode = modeForAccount?.Invoke(account.AccountId) ?? mode;
            if (authenticatedMode is not null) ctx.Response.Headers["X-CistaNAS-V8-Owner-Mode"] = authenticatedMode;
            return Results.Ok(new ConsentResponse(deploymentId, account.AccountId, consent.Revision, consent.Enabled));
        });

        routes.MapPut("", async (ConsentUpdate body, HttpContext ctx, UserManager<ApplicationUser> users,
            V8PasswordVaultStore store) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            var account = await V8PasswordVaultAccount.ResolveAsync(true, deploymentId, ctx, users);
            if (account is null) return Results.Unauthorized();
            if (body.ExpectedRevision is < 0 or long.MaxValue)
                return Results.BadRequest(new { code = "v8_vault_invalid_consent_revision" });
            bool written = active is null
                ? await store.TrySetConsentAsync(account, body.ExpectedRevision, body.Enabled, ctx.RequestAborted)
                : await store.TrySetVerifiedConsentAsync(account, body.ExpectedRevision, body.Enabled, active, ctx.RequestAborted);
            return written
                ? Results.NoContent()
                : Results.Conflict(new { code = "v8_vault_consent_conflict" });
        }).WithMetadata(new RequestSizeLimitAttribute(1024));
    }

    [JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
    internal sealed record ConsentUpdate([property: JsonRequired] long ExpectedRevision, [property: JsonRequired] bool Enabled);
    internal sealed record ConsentResponse(Guid DeploymentId, string UserId, long Revision, bool Enabled);
}
