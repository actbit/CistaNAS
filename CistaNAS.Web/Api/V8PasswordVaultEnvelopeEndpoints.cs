using System.Globalization;
using System.Text;
using CistaNAS.Web.Identity;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Services.V8;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;

namespace CistaNAS.Web.Api;

/// <summary>Opaque vault sync. Never accepts a passphrase or opens vault data.</summary>
internal static class V8PasswordVaultEnvelopeEndpoints
{
    internal const string Path = "/api/v8/password-vault/envelope";
    private const string Binary = "application/octet-stream";

    internal static void MapV8PasswordVaultEnvelope(this IEndpointRouteBuilder app, Guid deploymentId, V8SequentialWriterDrain? writerDrain = null,
        V8PostgreSqlWriterAdmission.State? active = null, bool strictStandard = false)
    {
        if (deploymentId == Guid.Empty)
            throw new ArgumentException("A configured V8 deployment is required.", nameof(deploymentId));
        var routes = app.MapGroup(Path)
            .RequireAuthorization(new AuthorizeAttribute { AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme })
            .RequireRateLimiting("api");
        V8OwnerWriteLifecycle.GuardMutations(routes, V8OwnerWriteLifecycle.Bind(app, writerDrain));

        routes.MapGet("", async (long consentRevision, HttpContext ctx, UserManager<ApplicationUser> users,
            V8PasswordVaultStore store) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            var account = await V8PasswordVaultAccount.ResolveAsync(true, deploymentId, ctx, users);
            if (account is null) return Results.Unauthorized();
            if (consentRevision <= 0) return Results.BadRequest();
            var envelope = await store.ReadWithConsentAsync(account, consentRevision, ctx.RequestAborted);
            if (envelope is null) return Results.NotFound();
            if ((active is not null || strictStandard) && !V8VaultEnvelopeWire.IsSupportedShape(envelope.Envelope)) return Results.Conflict();
            ctx.Response.Headers["X-CistaNAS-Vault-Deployment"] = deploymentId.ToString("D");
            ctx.Response.Headers["X-CistaNAS-Vault-Account"] = Convert.ToBase64String(Encoding.UTF8.GetBytes(account.AccountId));
            ctx.Response.Headers["X-CistaNAS-Vault-Revision"] = envelope.Revision.ToString(CultureInfo.InvariantCulture);
            return Results.Bytes(envelope.Envelope, Binary);
        });

        routes.MapPut("", async (long consentRevision, long expectedRevision, HttpContext ctx,
            UserManager<ApplicationUser> users, V8PasswordVaultStore store) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            var account = await V8PasswordVaultAccount.ResolveAsync(true, deploymentId, ctx, users);
            if (account is null) return Results.Unauthorized();
            if (!MatchesScope(ctx.Request.Headers, account)) return Results.Conflict();
            if (consentRevision <= 0 || expectedRevision is < 0 or long.MaxValue)
                return Results.BadRequest();
            if (!string.Equals(ctx.Request.ContentType, Binary, StringComparison.OrdinalIgnoreCase))
                return Results.StatusCode(StatusCodes.Status415UnsupportedMediaType);
            if (ctx.Request.ContentLength is not long length || length is < 16 or > V8PasswordVaultStore.MaxEnvelopeBytes)
                return Results.BadRequest();

            byte[] bytes = new byte[(int)length];
            try { await ctx.Request.Body.ReadExactlyAsync(bytes, ctx.RequestAborted); }
            catch (EndOfStreamException) { return Results.BadRequest(); }

            if ((active is not null || strictStandard) && !V8VaultEnvelopeWire.IsSupportedShape(bytes)) return Results.BadRequest();
            return (await store.WriteWithConsentAsync(account, consentRevision, expectedRevision, bytes,
                ctx.RequestAborted, active)) switch
            {
                V8PasswordVaultWrite.Written => Results.NoContent(),
                V8PasswordVaultWrite.Conflict or V8PasswordVaultWrite.StaleConsent => Results.Conflict(),
                _ => Results.BadRequest(),
            };
        }).WithMetadata(new RequestSizeLimitAttribute(V8PasswordVaultStore.MaxEnvelopeBytes));
    }
    private static bool MatchesScope(IHeaderDictionary headers, V8PasswordVaultAccount account)
    {
        var deployment = headers["X-CistaNAS-Vault-Deployment"];
        var user = headers["X-CistaNAS-Vault-Account"];
        return deployment.Count == 1 && user.Count == 1
            && string.Equals(deployment[0], account.DeploymentId.ToString("D"), StringComparison.Ordinal)
            && string.Equals(user[0], Convert.ToBase64String(Encoding.UTF8.GetBytes(account.AccountId)),
                StringComparison.Ordinal);
    }
}
