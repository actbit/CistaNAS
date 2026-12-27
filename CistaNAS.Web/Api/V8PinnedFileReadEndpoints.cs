using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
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
    internal sealed record ChunkDeclaration(int Ordinal, int CiphertextLength, string CiphertextSha256,
        [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] int Revision = 0);
    private const int MaxFileProofBytes = 8192;
    private static readonly JsonSerializerOptions ProofJson = new(JsonSerializerDefaults.Web)
    {
        MaxDepth = 9, PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, AllowDuplicateProperties = false,
    };

    internal sealed record OwnerProofReply(V8ConferredFileProof Proof, byte[] EncryptedMetadata);
    internal sealed record Descriptor(V8PinnedReadScope Scope, byte[] EncryptedMetadata,
        V8FileDekRecord Dek, ChunkDeclaration[] Chunks);

    internal static void MapV8PinnedFileReads(this IEndpointRouteBuilder app, Guid deploymentId, IStorageProvider storage, bool ownerOnlyReadOnly = false, V8SequentialWriterDrain? writerDrain = null, bool readOnly = false, bool useFileReadRateLimit = false, bool useMetadataReadRateLimit = false)
    {
        if (deploymentId == Guid.Empty) throw new ArgumentException("A deployment identity is required.", nameof(deploymentId));
        if (!storage.SupportsImmutableCreate) throw new ArgumentException("An immutable fixture store is required.", nameof(storage));
        const string file = "/volumes/{volumeId:guid}/files/{fileId:guid}";
        var routes = app.MapGroup("/api/v8").RequireRateLimiting("api")
            .RequireAuthorization(new AuthorizeAttribute { AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme });
        if (!ownerOnlyReadOnly && !readOnly) V8OwnerWriteLifecycle.GuardMutations(routes, V8OwnerWriteLifecycle.Bind(app, writerDrain));

        if (!ownerOnlyReadOnly) routes.MapGet("/receiver-slots/{slotId:guid}/volumes/{volumeId:guid}/files", async (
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
            ReadAsync(ctx, users, db, new(deploymentId, volumeId, fileId, epoch), generation, null, null)).RequireRateLimiting(useMetadataReadRateLimit ? "v8-metadata-read" : "api");
        routes.MapGet("/owner" + file + "/chunks/{ordinal:int}", (Guid volumeId, Guid fileId, int epoch, long generation,
                int ordinal, HttpContext ctx, UserManager<ApplicationUser> users, AppDbContext db) =>
            ReadAsync(ctx, users, db, new(deploymentId, volumeId, fileId, epoch), generation, null, ordinal)).RequireRateLimiting(readOnly || useFileReadRateLimit ? "file-read" : "api");
        if (!ownerOnlyReadOnly) routes.MapGet("/receiver-slots/{slotId:guid}" + file, (Guid slotId, Guid volumeId, Guid fileId, int epoch,
                long generation, HttpContext ctx, UserManager<ApplicationUser> users, AppDbContext db) =>
            ReadAsync(ctx, users, db, new(deploymentId, volumeId, fileId, epoch), generation, slotId, null)).RequireRateLimiting(useMetadataReadRateLimit ? "v8-metadata-read" : "api");
        if (!ownerOnlyReadOnly) routes.MapGet("/receiver-slots/{slotId:guid}" + file + "/chunks/{ordinal:int}", (Guid slotId, Guid volumeId,
                Guid fileId, int epoch, long generation, int ordinal, HttpContext ctx, UserManager<ApplicationUser> users, AppDbContext db) =>
            ReadAsync(ctx, users, db, new(deploymentId, volumeId, fileId, epoch), generation, slotId, ordinal)).RequireRateLimiting(readOnly || useFileReadRateLimit ? "file-read" : "api");

        if (!ownerOnlyReadOnly && !readOnly) routes.MapPut("/owner" + file + "/owner-proof", async (Guid volumeId, Guid fileId, int epoch, long generation,
            HttpContext ctx, UserManager<ApplicationUser> users, AppDbContext db) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            if (!ctx.Request.IsHttps) return Results.BadRequest();
            var account = await V8SigningIdentityEndpoints.ResolveCurrentAccountAsync(users, ctx);
            if (account is null) return Results.Unauthorized();
            if (!ctx.Request.HasJsonContentType() || ctx.Request.ContentLength is > MaxFileProofBytes)
                return Results.BadRequest();
            var body = new byte[MaxFileProofBytes + 1];
            int length = await ctx.Request.Body.ReadAtLeastAsync(body, body.Length, false, ctx.RequestAborted);
            if (length is < 1 or > MaxFileProofBytes) return Results.BadRequest();
            V8ConferredFileProof? proof;
            try { proof = JsonSerializer.Deserialize<V8ConferredFileProof>(body.AsSpan(0, length), ProofJson); }
            catch (JsonException) { return Results.BadRequest(); }
            if (proof is null) return Results.BadRequest();
            var store = new V8FileDescriptorStore(db);
            return (await store.StoreOwnerProofAsync(new(deploymentId, volumeId, fileId, epoch), generation,
                account.Id, proof, ctx.RequestAborted)) switch
            {
                V8DescriptorWriteResult.Written or V8DescriptorWriteResult.AlreadyWritten => Results.NoContent(),
                V8DescriptorWriteResult.Invalid => Results.BadRequest(),
                V8DescriptorWriteResult.Conflict => Results.Conflict(),
                _ => Results.NotFound(),
            };
        });

        if (!ownerOnlyReadOnly) routes.MapGet("/receiver-slots/{slotId:guid}" + file + "/owner-proof", async (Guid slotId,
            Guid volumeId, Guid fileId, int epoch, long generation, HttpContext ctx,
            UserManager<ApplicationUser> users, AppDbContext db) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            if (!ctx.Request.IsHttps) return Results.BadRequest();
            var account = await V8SigningIdentityEndpoints.ResolveCurrentAccountAsync(users, ctx);
            if (account is null) return Results.Unauthorized();
            var selected = await new V8RecipientFileReadService(db, storage).DescribeCurrentAsync(
                new(deploymentId, volumeId, fileId, epoch), account.Id, slotId, generation, ctx.RequestAborted);
            if (selected?.Delta is { } delta)
                return Results.Ok(new OwnerProofReply(delta.Intent.OwnerProof, delta.Intent.EncryptedMetadata));
            if (selected?.Sequential is { } sequential)
                return Results.Ok(new OwnerProofReply(sequential.OwnerProof, sequential.EncryptedMetadata));
            return selected?.Legacy is { OwnerProof: { } proof } legacy
                ? Results.Ok(new OwnerProofReply(proof, legacy.EncryptedMetadata))
                : Results.NotFound();
        });

        async Task<IResult> ReadAsync(HttpContext ctx, UserManager<ApplicationUser> users, AppDbContext db,
            V8FileDekContext scope, long generation, Guid? slotId, int? ordinal)
        {
            ctx.Response.Headers.CacheControl = "no-store";
            if (!ctx.Request.IsHttps) return Results.BadRequest(new { code = "v8_https_required" });
            var account = await V8SigningIdentityEndpoints.ResolveCurrentAccountAsync(users, ctx);
            if (account is null) return Results.Unauthorized();
            if (scope.KeyEpoch < 1 || generation < 1 || ordinal is < 0 or >= V8PinnedFileReader.MaxManifestChunks)
                return Results.NotFound();
            var ct = ctx.RequestAborted;

            // Authorize again for each chunk. A prior descriptor is not a grant or an object locator.
            var selection = slotId.HasValue
                ? await new V8RecipientFileReadService(db, storage).DescribeCurrentAsync(scope, account.Id, slotId.Value, generation, ct)
                : null;
            var legacy = slotId.HasValue ? selection?.Legacy
                : await new V8FileDescriptorStore(db).ReadCommittedOwnAsync(scope, account.Id, generation, ct);
            var sequential = selection?.Sequential;
            if (!slotId.HasValue && legacy is null)
                sequential = await new V8SequentialCommittedReadService(db)
                    .DescribeNamedOwnForAccountAsync(new(scope, generation), account.Id, ct);
            var delta = selection?.Delta;
            if (!slotId.HasValue && legacy is null && sequential is null)
                delta = await V8DeltaCommittedStore.DescribeNamedOwnForAccountAsync(db, new(scope, generation), account.Id, ct);
            if (delta is not null)
            {
                if (!ordinal.HasValue)
                    return RespondDescriptor(ctx, new Descriptor(new(scope, generation), delta.Intent.EncryptedMetadata, delta.Intent.Dek,
                        delta.Objects.Select(c => new ChunkDeclaration(c.Ordinal, c.Length, c.Sha256, c.Revision)).ToArray()));
                if (ordinal.Value >= delta.Objects.Count) return Results.NotFound();
                var reference = delta.Objects[ordinal.Value];
                byte[] body = await V8EncryptedObjectStaging.ReadVerifiedChunkAsync(storage, reference.Key,
                    new(reference.Ordinal, reference.Length, Convert.FromHexString(reference.Sha256)), ct);
                ctx.Response.Headers["X-Cista-V8-Generation"] = generation.ToString(CultureInfo.InvariantCulture);
                ctx.Response.Headers["X-Cista-V8-Ordinal"] = ordinal.Value.ToString(CultureInfo.InvariantCulture);
                ctx.Response.Headers["X-Cista-V8-Revision"] = reference.Revision.ToString(CultureInfo.InvariantCulture);
                return Results.File(body, "application/octet-stream");
            }
            if (sequential is not null)
            {
                if (!ordinal.HasValue)
                    return RespondDescriptor(ctx, new Descriptor(new(scope, generation), sequential.EncryptedMetadata, sequential.Dek,
                        sequential.Objects.Select(c => new ChunkDeclaration(c.Ordinal, c.CiphertextLength,
                            c.CiphertextSha256)).ToArray()));
                if (ordinal.Value >= sequential.Objects.Count) return Results.NotFound();
                var reference = sequential.Objects[ordinal.Value];
                var objectReference = new V8StagedObjectReference(reference.Ordinal, reference.CiphertextLength,
                    Convert.FromHexString(reference.CiphertextSha256));
                byte[] body = await V8EncryptedObjectStaging.ReadVerifiedChunkAsync(storage,
                    V8SequentialStagingService.ObjectKey(sequential.Reservation, ordinal.Value), objectReference, ct);
                ctx.Response.Headers["X-Cista-V8-Generation"] = generation.ToString(CultureInfo.InvariantCulture);
                ctx.Response.Headers["X-Cista-V8-Ordinal"] = ordinal.Value.ToString(CultureInfo.InvariantCulture);
                return Results.File(body, "application/octet-stream");
            }
            var selected = legacy;
            if (selected?.Manifest is not { } manifest) return Results.NotFound();
            if (!ordinal.HasValue)
                return RespondDescriptor(ctx, new Descriptor(new(scope, selected.Generation), selected.EncryptedMetadata, selected.Dek,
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

    private static IResult RespondDescriptor(HttpContext ctx, Descriptor descriptor)
    {
        ctx.Response.Headers.Vary = "Accept";
        // Only explicitly requested compact transport; existing JSON consumers remain compatible.
        if (!ctx.Request.GetTypedHeaders().Accept.Any(a => a.Quality.GetValueOrDefault(1) > 0
            && string.Equals(a.MediaType.Value, V8CompactPinnedWire.MediaType, StringComparison.OrdinalIgnoreCase)))
            return Results.Ok(descriptor);
        var header = new V8CompactPinnedHeader(descriptor.Scope, descriptor.EncryptedMetadata, descriptor.Dek);
        return Results.Bytes(V8CompactPinnedWire.Encode(header, descriptor.Chunks.Select(c =>
            new V8CompactPinnedRow(c.Ordinal, c.CiphertextLength, c.CiphertextSha256, c.Revision)).ToArray()),
            V8CompactPinnedWire.MediaType);
    }

}
