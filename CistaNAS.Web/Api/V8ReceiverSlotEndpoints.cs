using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;

namespace CistaNAS.Web.Api;

/// <summary>Recipient-only policy management. These routes cannot attach or grant access to a volume.</summary>
internal static class V8ReceiverSlotEndpoints
{
    private const string Route = "/api/v8/receiver-slots";
    private const int PageSize = 25;

    internal static void MapV8ReceiverSlots(this IEndpointRouteBuilder app, Guid deploymentId, V8SequentialWriterDrain? writerDrain = null, bool readOnly = false, bool useMetadataReadRateLimit = false, bool standardEdit = false)
    {
        var routes = app.MapGroup(Route)
            .RequireAuthorization(new AuthorizeAttribute { AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme })
            .RequireRateLimiting("api");
        if (!readOnly) V8OwnerWriteLifecycle.GuardMutations(routes, V8OwnerWriteLifecycle.Bind(app, writerDrain));

        if (!readOnly) routes.MapPost("", async (V8ReceiverSlotRegistration? request, UserManager<ApplicationUser> accounts,
            V8SigningIdentityRegistry identities, V8VolumeSlotRegistry slots, HttpContext ctx) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            if (!ctx.Request.IsHttps) return Results.BadRequest(new { code = "v8_https_required" });
            var receiver = await V8SigningIdentityEndpoints.ResolveCurrentAccountAsync(accounts, ctx);
            if (receiver is null) return Results.Unauthorized();
            var invalid = Results.BadRequest(new { code = "v8_invalid_receiver_slot" });
            if (!HasValidShape(request) || request is null
                || request.Policy.Generation != 1 || request.Policy.DeploymentId != deploymentId
                || !string.Equals(request.Policy.RecipientId, receiver.Id, StringComparison.Ordinal))
                return invalid;

            var identity = await identities.ReadOwnAsync(deploymentId, receiver.Id, ctx.RequestAborted);
            if (identity is null)
                return Results.Conflict(new { code = "v8_signing_identity_required" });

            bool added;
            try
            {
                added = await slots.DefineAsync(receiver.Id, deploymentId, request.Policy, request.PolicySignature,
                    new V8SlotSignerPin(receiver.Id, identity.Card.Fingerprint), identity.Card.SigningPublicKey,
                    request.SlotEncryptionPublicKey, request.UserSet, ctx.RequestAborted);
            }
            catch (ArgumentException) { return invalid; }
            if (!added)
                return await slots.ExistsOwnAsync(receiver.Id, deploymentId, request.Policy.SlotId, ctx.RequestAborted)
                    ? Results.Conflict(new { code = "v8_receiver_slot_already_registered" }) : invalid;
            return Results.Created($"{Route}/{request.Policy.SlotId:D}", new { slotId = request.Policy.SlotId });
        }).WithMetadata(new RequestSizeLimitAttribute(384 * 1024));

        if (!readOnly && standardEdit) routes.MapPut("/{slotId:guid}", async (Guid slotId,
            V8ReceiverSlotUpdate? update, UserManager<ApplicationUser> accounts,
            V8SigningIdentityRegistry identities, V8VolumeSlotRegistry slots, HttpContext ctx) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            if (!ctx.Request.IsHttps) return Results.BadRequest(new { code = "v8_https_required" });
            var receiver = await V8SigningIdentityEndpoints.ResolveCurrentAccountAsync(accounts, ctx);
            if (receiver is null) return Results.Unauthorized();
            var invalid = Results.BadRequest(new { code = "v8_invalid_receiver_slot_update" });
            if (update is null || update.ExpectedGeneration < 1 || update.ExpectedGeneration == int.MaxValue
                || update.ExpectedPolicySha256?.Length != 32 || !HasValidShape(update.Registration)
                || update.Registration.Policy.SlotId != slotId
                || update.Registration.Policy.Generation != update.ExpectedGeneration + 1
                || update.Registration.Policy.DeploymentId != deploymentId
                || update.Registration.Policy.RecipientId != receiver.Id) return invalid;
            var identity = await identities.ReadOwnAsync(deploymentId, receiver.Id, ctx.RequestAborted);
            if (identity is null) return Results.Conflict(new { code = "v8_signing_identity_required" });
            try
            {
                return await slots.UpdateUnusedOwnAsync(receiver.Id, deploymentId, slotId,
                    update.ExpectedGeneration, update.ExpectedPolicySha256, update.Registration,
                    new(receiver.Id, identity.Card.Fingerprint), identity.Card.SigningPublicKey, ctx.RequestAborted)
                    ? Results.NoContent() : Results.Conflict(new { code = "v8_slot_update_conflict" });
            }
            catch (ArgumentException) { return invalid; }
        }).WithMetadata(new RequestSizeLimitAttribute(384 * 1024));

        routes.MapGet("", async (int? offset, UserManager<ApplicationUser> accounts, V8VolumeSlotRegistry slots,
            HttpContext ctx) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            if (!ctx.Request.IsHttps) return Results.BadRequest(new { code = "v8_https_required" });
            var receiver = await V8SigningIdentityEndpoints.ResolveCurrentAccountAsync(accounts, ctx);
            if (receiver is null) return Results.Unauthorized();
            int start = offset ?? 0;
            if (start is < 0 or > 100_000) return Results.BadRequest(new { code = "v8_invalid_slot_offset" });

            // Capability belongs to this authenticated recipient-only route. Older
            // clients ignore the header; unsupported/read-only hosts omit it.
            if (!readOnly && standardEdit)
            {
                ctx.Response.Headers["X-CistaNAS-V8-Slot-Edit"] = "unused-v1";
                // Keep the old capability for old clients. The separate exact
                // capability means existing attachments retain signed policy history.
                ctx.Response.Headers["X-CistaNAS-V8-Slot-Active-Edit"] = "retained-v1";
            }
            var page = await slots.ListOwnAsync(receiver.Id, deploymentId, start, PageSize + 1, ctx.RequestAborted);
            return Results.Ok(new V8ReceiverSlotPage(page.Take(PageSize).ToArray(),
                page.Count > PageSize ? start + PageSize : null));
        }).RequireRateLimiting(useMetadataReadRateLimit ? "v8-metadata-read" : "api");

        routes.MapGet("/{slotId:guid}", async (Guid slotId, UserManager<ApplicationUser> accounts,
            V8SigningIdentityRegistry identities, V8VolumeSlotRegistry slots, HttpContext ctx) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            if (!ctx.Request.IsHttps) return Results.BadRequest(new { code = "v8_https_required" });
            var receiver = await V8SigningIdentityEndpoints.ResolveCurrentAccountAsync(accounts, ctx);
            if (receiver is null) return Results.Unauthorized();
            var request = await slots.ReadOwnAsync(receiver.Id, deploymentId, slotId, ctx.RequestAborted);
            if (request is null) return Results.NotFound();

            var signingIdentity = await identities.ReadOwnAsync(deploymentId, receiver.Id, ctx.RequestAborted);
            var publicKey = signingIdentity?.Card.SigningPublicKey;
            var pin = signingIdentity is null ? null : new V8SlotSignerPin(receiver.Id, signingIdentity.Card.Fingerprint);
            if (publicKey is null || pin is null || !HasValidShape(request)
                || !V8SlotSignatures.VerifyPolicy(request.Policy, request.PolicySignature, pin, publicKey, deploymentId, slotId, 1)
                || !V8SlotSignatures.MatchesSlotEncryptionKey(request.Policy, request.SlotEncryptionPublicKey)
                || request.UserSet.Any(entry => !V8SlotSignatures.VerifyUserSetEntry(request.Policy, entry, pin, publicKey)))
                return Results.Problem(statusCode: StatusCodes.Status500InternalServerError,
                    title: "Stored V8 receiver slot could not be verified.");
            return Results.Ok(request);
        }).RequireRateLimiting(useMetadataReadRateLimit ? "v8-metadata-read" : "api");
    }

    private static bool HasValidShape(V8ReceiverSlotRegistration? request)
    {
        if (request?.Policy is not { Generation: > 0 } policy
            || policy.SlotId == Guid.Empty || policy.MaxVolumes is < 1 or > 1024
            || policy.SlotPublicKeySha256?.Length != 32 || policy.DerivationSalt?.Length != V8SlotIdentity.SaltSize
            || policy.Owners is null || policy.Owners.Count > 64
            || request.PolicySignature?.Length != 3309 || request.SlotEncryptionPublicKey?.Length != 22696
            || request.UserSet is null || request.UserSet.Count != policy.Owners.Count)
            return false;

        return policy.Owners.All(owner => owner is not null && IsIdentityField(owner.UserId, owner.Fingerprint))
            && request.UserSet.All(entry => entry is not null && IsIdentityField(entry.UserId, entry.Fingerprint)
                && entry.Signature?.Length == 3309);
    }

    private static bool IsIdentityField(string? userId, string? fingerprint) =>
        userId is { Length: > 0 and <= 256 } && fingerprint is { Length: 64 } && fingerprint.All(Uri.IsHexDigit);
}
