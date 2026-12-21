using System.Globalization;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;

namespace CistaNAS.Web.Api;

// Dormant fixture adapter. Do not map from product startup: the staged write, retention and recovery gates are separate.
internal static class V8PinnedFileReadEndpoints
{
    internal sealed record ChunkDeclaration(int Ordinal, int CiphertextLength, string CiphertextSha256);
    internal sealed record Descriptor(V8PinnedReadScope Scope, byte[] EncryptedMetadata,
        V8FileDekRecord Dek, ChunkDeclaration[] Chunks);

    internal static void MapV8PinnedFileReads(this IEndpointRouteBuilder app, Guid deploymentId, IStorageProvider storage)
    {
        if (deploymentId == Guid.Empty) throw new ArgumentException("A deployment identity is required.", nameof(deploymentId));
        if (!storage.SupportsImmutableCreate) throw new ArgumentException("An immutable fixture store is required.", nameof(storage));
        const string file = "/volumes/{volumeId:guid}/files/{fileId:guid}";
        var routes = app.MapGroup("/api/v8").RequireRateLimiting("api")
            .RequireAuthorization(new AuthorizeAttribute { AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme });

        routes.MapGet("/receiver-slots/{slotId:guid}/volumes/{volumeId:guid}/files", async (
            Guid slotId, Guid volumeId, int epoch, int? offset, int? limit, HttpContext ctx,
            UserManager<ApplicationUser> users, AppDbContext db) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            if (!ctx.Request.IsHttps) return Results.BadRequest(new { code = "v8_https_required" });
            var account = await V8SigningIdentityEndpoints.ResolveCurrentAccountAsync(users, ctx);
            if (account is null) return Results.Unauthorized();
            int start = offset ?? 0, count = limit ?? 32;
            if (slotId == Guid.Empty || volumeId == Guid.Empty || epoch < 1
                || start is < 0 or > V8VolumeSlotRegistry.MaxFileHintOffset || count is < 1 or > 64)
                return Results.BadRequest(new { code = "v8_received_file_page_invalid" });
            // A syntactically valid but inaccessible volume is indistinguishable from an empty page.
            return Results.Ok(await new V8VolumeSlotRegistry(db).ListReceivedFileHintsAsync(deploymentId,
                account.Id, slotId, volumeId, epoch, start, count, ctx.RequestAborted));
        });

        routes.MapGet("/owner" + file, (Guid volumeId, Guid fileId, int epoch, long generation,
                HttpContext ctx, UserManager<ApplicationUser> users, AppDbContext db) =>
            ReadAsync(ctx, users, db, new(deploymentId, volumeId, fileId, epoch), generation, null, null));
        routes.MapGet("/owner" + file + "/chunks/{ordinal:int}", (Guid volumeId, Guid fileId, int epoch, long generation,
                int ordinal, HttpContext ctx, UserManager<ApplicationUser> users, AppDbContext db) =>
            ReadAsync(ctx, users, db, new(deploymentId, volumeId, fileId, epoch), generation, null, ordinal));
        routes.MapGet("/receiver-slots/{slotId:guid}" + file, (Guid slotId, Guid volumeId, Guid fileId, int epoch,
                long generation, HttpContext ctx, UserManager<ApplicationUser> users, AppDbContext db) =>
            ReadAsync(ctx, users, db, new(deploymentId, volumeId, fileId, epoch), generation, slotId, null));
        routes.MapGet("/receiver-slots/{slotId:guid}" + file + "/chunks/{ordinal:int}", (Guid slotId, Guid volumeId,
                Guid fileId, int epoch, long generation, int ordinal, HttpContext ctx, UserManager<ApplicationUser> users, AppDbContext db) =>
            ReadAsync(ctx, users, db, new(deploymentId, volumeId, fileId, epoch), generation, slotId, ordinal));

        async Task<IResult> ReadAsync(HttpContext ctx, UserManager<ApplicationUser> users, AppDbContext db,
            V8FileDekContext scope, long generation, Guid? slotId, int? ordinal)
        {
            ctx.Response.Headers.CacheControl = "no-store";
            if (!ctx.Request.IsHttps) return Results.BadRequest(new { code = "v8_https_required" });
            var account = await V8SigningIdentityEndpoints.ResolveCurrentAccountAsync(users, ctx);
            if (account is null) return Results.Unauthorized();
            if (scope.KeyEpoch < 1 || generation < 1 || ordinal is < 0 or >= V8StagedObjectManifest.MaxChunks)
                return Results.NotFound();
            var ct = ctx.RequestAborted;

            // Authorize again for each chunk. A prior descriptor is not a grant or an object locator.
            var selected = slotId.HasValue
                ? await new V8RecipientFileReadService(db, storage).DescribeAsync(scope, account.Id, slotId.Value, generation, ct)
                : await new V8FileDescriptorStore(db).ReadCommittedOwnAsync(scope, account.Id, generation, ct);
            if (selected?.Manifest is not { } manifest) return Results.NotFound();
            if (!ordinal.HasValue)
                return Results.Ok(new Descriptor(new(scope, selected.Generation), selected.EncryptedMetadata, selected.Dek,
                    manifest.Chunks.Select(c => new ChunkDeclaration(c.Ordinal, c.Length, Convert.ToHexString(c.Sha256))).ToArray()));

            if (ordinal.Value >= manifest.Chunks.Length) return Results.NotFound();
            var chunk = manifest.Chunks[ordinal.Value];
            var ciphertext = await V8EncryptedObjectStaging.ReadVerifiedChunkAsync(storage,
                manifest.Key(scope, ordinal.Value), chunk, ct);
            ctx.Response.Headers["X-Cista-V8-Generation"] = selected.Generation.ToString(CultureInfo.InvariantCulture);
            ctx.Response.Headers["X-Cista-V8-Ordinal"] = chunk.Ordinal.ToString(CultureInfo.InvariantCulture);
            return Results.File(ciphertext, "application/octet-stream");
        }
    }
}
