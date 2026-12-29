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
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Api;

// Dormant fixture adapter. Do not map from product startup: the staged write, retention and recovery gates are separate.
internal static class V8PinnedFileReadEndpoints
{
    internal sealed record ChunkDeclaration(int Ordinal, int CiphertextLength, string CiphertextSha256,
        [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] int Revision = 0);
    private const int MaxFileProofBytes = 8192;
    private const string ReadLeaseHeader = "X-Cista-V8-Read-Lease";
    // Process-local, bounded owner handle snapshot. This records only verified
    // immutable ciphertext references, never a plaintext buffer or secret key.
    // Offline-only reclamation cannot run concurrently with this writer; a
    // process restart invalidates every lease. Any future live GC must fence it.
    internal sealed record LeaseChunk(string Key, int Ordinal, int Length, string Sha256, int Revision);
    internal sealed class ReadLeaseCache(TimeProvider? timeProvider = null)
    {
        private const int MaxLeases = 128, MaxReferences = 262144;
        private static readonly TimeSpan Idle = TimeSpan.FromMinutes(10), Absolute = TimeSpan.FromHours(4);
        private sealed record Lease(string Account, Guid Login, V8PinnedReadScope Scope, LeaseChunk[] Chunks,
            long Created, long LastUsed);
        private readonly Dictionary<Guid, Lease> leases = new();
        private readonly object gate = new();
        private readonly TimeProvider clock = timeProvider ?? TimeProvider.System;
        private int references;
        private void Expire(long now)
        {
            foreach (var id in leases.Where(x => clock.GetElapsedTime(x.Value.Created, now) >= Absolute
                || clock.GetElapsedTime(x.Value.LastUsed, now) >= Idle).Select(x => x.Key).ToArray())
            {
                references -= leases[id].Chunks.Length;
                leases.Remove(id);
            }
        }
        internal Guid? Open(string account, Guid login, V8PinnedReadScope scope, Func<LeaseChunk[]> capture)
        {
            lock (gate)
            {
                long now = clock.GetTimestamp();
                Expire(now);
                // Repeated descriptor requests in the same authenticated
                // login for an immutable generation share one bounded snapshot.
                foreach (var item in leases)
                    if (item.Value.Account == account && item.Value.Login == login && item.Value.Scope == scope)
                    {
                        leases[item.Key] = item.Value with { LastUsed = now };
                        return item.Key;
                    }
                if (leases.Count >= MaxLeases || references >= MaxReferences) return null;
                var chunks = capture();
                if (chunks.Length is < 1 or > V8PinnedFileReader.MaxManifestChunks
                    || chunks.Length > MaxReferences - references
                    || chunks.Where((c, i) => c.Ordinal != i || c.Length <= 0 || c.Revision < 0
                        || c.Key.Length is < 1 or > 1024 || c.Sha256.Length != 64).Any()) return null;
                Guid id = Guid.NewGuid();
                leases.Add(id, new(account, login, scope, chunks, now, now));
                references += chunks.Length;
                return id;
            }
        }
        internal LeaseChunk? Find(Guid id, string account, Guid login, V8PinnedReadScope scope, int ordinal)
        {
            lock (gate)
            {
                long now = clock.GetTimestamp();
                Expire(now);
                if (!leases.TryGetValue(id, out var lease) || lease.Account != account || lease.Login != login
                    || lease.Scope != scope || ordinal < 0 || ordinal >= lease.Chunks.Length) return null;
                leases[id] = lease with { LastUsed = now };
                return lease.Chunks[ordinal];
            }
        }
    }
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
        var ownerReadLeases = new ReadLeaseCache();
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

            // Existing clients retain current-generation behavior. A negotiated
            // owner lease selects an old immutable reference only after fresh
            // current-file authorization; it is not a grant. Recipient grants
            // are deliberately unchanged until the slot/revocation fence is qualified.
            Guid login = Guid.Empty;
            bool ownerLease = !slotId.HasValue && !ownerOnlyReadOnly && !readOnly
                && Guid.TryParse(ctx.User.FindFirst("jti")?.Value, out login) && login != Guid.Empty;
            string requestedLease = ctx.Request.Headers[ReadLeaseHeader].ToString();
            V8PinnedReadScope pinned = new(scope, generation);
            void OfferLease(Func<LeaseChunk[]> capture)
            {
                if (ownerLease && requestedLease == "open"
                    && ownerReadLeases.Open(account.Id, login, pinned, capture) is Guid lease)
                    ctx.Response.Headers[ReadLeaseHeader] = lease.ToString("N");
            }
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
            if (ownerLease && ordinal.HasValue && Guid.TryParseExact(requestedLease, "N", out Guid leaseId))
            {
                if (legacy is not null || sequential is not null || delta is not null)
                    _ = ownerReadLeases.Find(leaseId, account.Id, login, pinned, ordinal.Value);
                else
                {
                    // Only a reference captured at successful open, not an
                    // arbitrary old generation or caller-supplied object key.
                    var reference = ownerReadLeases.Find(leaseId, account.Id, login, pinned, ordinal.Value);
                    if (reference is null) return Results.NotFound();
                    long? latest = await db.Set<V8FileDescriptorRecord>().AsNoTracking().Where(f =>
                        f.DeploymentId == scope.DeploymentId && f.VolumeId == scope.VolumeId && f.FileId == scope.FileId
                        && f.KeyEpoch == scope.KeyEpoch).Select(f => (long?)f.Generation).SingleOrDefaultAsync(ct);
                    if (latest is not long current || current <= generation) return Results.NotFound();
                    // The authenticated current owner/epoch, signed descriptor,
                    // receipt and undeleted file must still be valid. No historic
                    // access if the current canonical proof is missing/invalid.
                    if (await new V8FileDescriptorStore(db).ReadCommittedOwnAsync(scope, account.Id, current, ct) is null
                        && await new V8SequentialCommittedReadService(db).DescribeNamedOwnForAccountAsync(new(scope, current), account.Id, ct) is null
                        && await V8DeltaCommittedStore.DescribeNamedOwnForAccountAsync(db, new(scope, current), account.Id, ct) is null)
                        return Results.NotFound();
                    byte[] held = await V8EncryptedObjectStaging.ReadVerifiedChunkAsync(storage, reference.Key,
                        new(reference.Ordinal, reference.Length, Convert.FromHexString(reference.Sha256)), ct);
                    ctx.Response.Headers["X-Cista-V8-Generation"] = generation.ToString(CultureInfo.InvariantCulture);
                    ctx.Response.Headers["X-Cista-V8-Ordinal"] = ordinal.Value.ToString(CultureInfo.InvariantCulture);
                    ctx.Response.Headers["X-Cista-V8-Revision"] = reference.Revision.ToString(CultureInfo.InvariantCulture);
                    return Results.File(held, "application/octet-stream");
                }
            }
            if (delta is not null)
            {
                if (!ordinal.HasValue)
                {
                    OfferLease(() => delta.Objects.Select(c => new LeaseChunk(c.Key, c.Ordinal, c.Length, c.Sha256, c.Revision)).ToArray());
                    return RespondDescriptor(ctx, new Descriptor(new(scope, generation), delta.Intent.EncryptedMetadata, delta.Intent.Dek,
                        delta.Objects.Select(c => new ChunkDeclaration(c.Ordinal, c.Length, c.Sha256, c.Revision)).ToArray()));
                }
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
                {
                    OfferLease(() => sequential.Objects.Select(c => new LeaseChunk(
                        V8SequentialStagingService.ObjectKey(sequential.Reservation, c.Ordinal), c.Ordinal, c.CiphertextLength, c.CiphertextSha256, 0)).ToArray());
                    return RespondDescriptor(ctx, new Descriptor(new(scope, generation), sequential.EncryptedMetadata, sequential.Dek,
                        sequential.Objects.Select(c => new ChunkDeclaration(c.Ordinal, c.CiphertextLength,
                            c.CiphertextSha256)).ToArray()));
                }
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
            {
                OfferLease(() => manifest.Chunks.Select(c => new LeaseChunk(
                    manifest.Key(scope, c.Ordinal), c.Ordinal, c.Length, Convert.ToHexString(c.Sha256), 0)).ToArray());
                return RespondDescriptor(ctx, new Descriptor(new(scope, selected.Generation), selected.EncryptedMetadata, selected.Dek,
                    manifest.Chunks.Select(c => new ChunkDeclaration(c.Ordinal, c.Length, Convert.ToHexString(c.Sha256))).ToArray()));
            }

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
