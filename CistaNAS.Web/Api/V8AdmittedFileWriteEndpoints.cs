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

// Explicit mapping only while the admission lifecycle and paired recovery remain unshipped.
internal static class V8AdmittedFileWriteEndpoints
{
    private const int MaxJson = 96 * 1024;
    private static readonly JsonSerializerOptions Wire = new(JsonSerializerDefaults.Web)
    {
        MaxDepth = 12,
        PropertyNameCaseInsensitive = false,
        NumberHandling = JsonNumberHandling.Strict,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        AllowDuplicateProperties = false,
    };

    internal sealed record SavePlan(long ExpectedGeneration, int[] CiphertextLengths,
        byte[] EncryptedMetadata, V8FileDekRecord Dek)
    {
        internal V8AdmissionPlan Bind(V8FileDekContext scope, Guid saveId)
            => new(scope, saveId, ExpectedGeneration, CiphertextLengths, EncryptedMetadata, Dek);
    }

    private sealed record SignedSavePlan(long ExpectedGeneration, int[] CiphertextLengths,
        byte[] EncryptedMetadata, V8FileDekRecord Dek, V8ConferredFileProof OwnerProof)
    {
        internal V8AdmissionPlan? Bind(V8FileDekContext scope, Guid saveId)
            => OwnerProof is null ? null : new(scope, saveId, ExpectedGeneration, CiphertextLengths,
                EncryptedMetadata, Dek, OwnerProof);
    }

    private sealed record NamedSavePlan(long ExpectedGeneration, int[] CiphertextLengths,
        byte[] EncryptedMetadata, V8FileDekRecord Dek, V8ConferredFileProof OwnerProof,
        V8AuthenticatedNamespaceRecord NamespaceRecord)
    {
        internal V8AdmissionPlan? Bind(V8FileDekContext scope, Guid saveId, int nameParentDepth)
            => OwnerProof is null || NamespaceRecord?.Mutation is not { } name
                || (nameParentDepth > 0 ? name.ParentNodeId is null : name.ParentNodeId is not null)
                ? null : new(scope, saveId, ExpectedGeneration, CiphertextLengths,
                    EncryptedMetadata, Dek, OwnerProof, NamespaceRecord, nameParentDepth);
    }

    private sealed record NamedCommitRequest(NamedSavePlan Plan, V8StagedObjectReference[] Chunks);
    private sealed record SignedCommitRequest(SignedSavePlan Plan, V8StagedObjectReference[] Chunks);
    internal sealed record CommitRequest(SavePlan Plan, V8StagedObjectReference[] Chunks);
    internal sealed record CommitReceipt(long Generation, bool Replay);

    internal static void MapV8AdmittedFileWrites(this IEndpointRouteBuilder app, Guid deploymentId, IStorageProvider storage,
        V8SequentialWriterDrain? writerDrain = null)
        => MapAdmittedWrites(app, deploymentId, storage, signed: false, writerDrain: writerDrain);

    internal static void MapV8SignedAdmittedFileWrites(this IEndpointRouteBuilder app, Guid deploymentId, IStorageProvider storage,
        V8SequentialWriterDrain? writerDrain = null, bool useMetadataReadRateLimit = false, V8AdmissionLimits? admissionLimits = null)
        => MapAdmittedWrites(app, deploymentId, storage, signed: true, writerDrain: writerDrain, useMetadataReadRateLimit: useMetadataReadRateLimit, admissionLimits: admissionLimits);

    internal static void MapV8NamedAdmittedFileWrites(this IEndpointRouteBuilder app, Guid deploymentId, IStorageProvider storage,
        V8SequentialWriterDrain? writerDrain = null, bool useMetadataReadRateLimit = false, V8AdmissionLimits? admissionLimits = null)
        => MapAdmittedWrites(app, deploymentId, storage, signed: true, named: true, writerDrain: writerDrain, useMetadataReadRateLimit: useMetadataReadRateLimit, admissionLimits: admissionLimits);

    internal static void MapV8NamedChildAdmittedFileWrites(this IEndpointRouteBuilder app, Guid deploymentId, IStorageProvider storage,
        V8SequentialWriterDrain? writerDrain = null, bool useMetadataReadRateLimit = false, V8AdmissionLimits? admissionLimits = null)
        => MapAdmittedWrites(app, deploymentId, storage, signed: true, named: true, nameParentDepth: 1, writerDrain: writerDrain, useMetadataReadRateLimit: useMetadataReadRateLimit, admissionLimits: admissionLimits);

    internal static void MapV8NamedDeeperAdmittedFileWrites(this IEndpointRouteBuilder app, Guid deploymentId, IStorageProvider storage,
        V8SequentialWriterDrain? writerDrain = null, bool useMetadataReadRateLimit = false, V8AdmissionLimits? admissionLimits = null)
        => MapAdmittedWrites(app, deploymentId, storage, signed: true, named: true, nameParentDepth: 2, writerDrain: writerDrain, useMetadataReadRateLimit: useMetadataReadRateLimit, admissionLimits: admissionLimits);

    internal static void MapV8NamedNestedAdmittedFileWrites(this IEndpointRouteBuilder app, Guid deploymentId, IStorageProvider storage,
        V8SequentialWriterDrain? writerDrain = null, bool useMetadataReadRateLimit = false, V8AdmissionLimits? admissionLimits = null)
        => MapAdmittedWrites(app, deploymentId, storage, signed: true, named: true, nameParentDepth: V8AtomicNamedCreate.AnyParentDepth, writerDrain: writerDrain, useMetadataReadRateLimit: useMetadataReadRateLimit, admissionLimits: admissionLimits);

    private static void MapAdmittedWrites(IEndpointRouteBuilder app, Guid deploymentId, IStorageProvider storage,
        bool signed, bool named = false, int nameParentDepth = 0, V8SequentialWriterDrain? writerDrain = null, bool useMetadataReadRateLimit = false, V8AdmissionLimits? admissionLimits = null)
    {
        if (deploymentId == Guid.Empty || !storage.SupportsImmutableCreate)
            throw new ArgumentException("A V8 deployment and immutable store are required.");
        var policy = admissionLimits ?? V8AdmissionLimits.Default;
        policy.Validate();
        var drain = V8OwnerWriteLifecycle.Bind(app, writerDrain);
        app.MapMethods("/api/v8/owner/volumes/" + (nameParentDepth == V8AtomicNamedCreate.AnyParentDepth ? "named-nested-file-save-capability" : nameParentDepth == 2 ? "named-deeper-file-save-capability" : nameParentDepth == 1 ? "named-child-file-save-capability" : named ? "named-file-save-capability" : signed ? "signed-file-save-capability" : "file-save-capability"),
            [HttpMethods.Head], (HttpContext ctx) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            if (signed && !ctx.Request.IsHttps) return Results.BadRequest();
            if (!drain.IsAccepting) return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            ctx.Response.Headers["X-CistaNAS-V8-Owner-Save-Capability"] = nameParentDepth == V8AtomicNamedCreate.AnyParentDepth ? "owner-save-v6-named-nested" : nameParentDepth == 2 ? "owner-save-v5-named-child-directory-file" : nameParentDepth == 1 ? "owner-save-v4-named-root-child" : named ? "owner-save-v3-named-root" : signed ? "owner-save-v2-signed" : "owner-save-v1";
            return Results.NoContent();
        })
            .RequireAuthorization(new AuthorizeAttribute { AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme })
            .RequireRateLimiting(useMetadataReadRateLimit ? "v8-metadata-read" : "api");

        var routes = app.MapGroup("/api/v8/owner/volumes/{volumeId:guid}/files/{fileId:guid}/"
            + (nameParentDepth == V8AtomicNamedCreate.AnyParentDepth ? "named-nested-saves" : nameParentDepth == 2 ? "named-deeper-saves" : nameParentDepth == 1 ? "named-child-saves" : named ? "named-saves" : signed ? "signed-saves" : "saves") + "/{saveId:guid}")
            .RequireAuthorization(new AuthorizeAttribute { AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme })
            .RequireRateLimiting("api");
        V8OwnerWriteLifecycle.GuardMutations(routes, drain);

        routes.MapPut("/admission", (Guid volumeId, Guid fileId, Guid saveId, int epoch,
            HttpContext ctx, UserManager<ApplicationUser> users, AppDbContext db) =>
            RunAsync(ctx, users, db, new(deploymentId, volumeId, fileId, epoch), saveId, async (writer, owner, scope, ct) =>
            {
                var plan = named
                    ? (await ReadJsonAsync<NamedSavePlan>(ctx.Request, ct))?.Bind(scope, saveId, nameParentDepth)
                    : signed ? (await ReadJsonAsync<SignedSavePlan>(ctx.Request, ct))?.Bind(scope, saveId)
                    : (await ReadJsonAsync<SavePlan>(ctx.Request, ct))?.Bind(scope, saveId);
                return plan is null ? Results.BadRequest()
                    : AdmissionResponse(await writer.BeginAsync(plan, owner, ct));
            }));

        routes.MapPut("/chunks/{ordinal:int}", (Guid volumeId, Guid fileId, Guid saveId, int epoch, int ordinal,
            string sha256, HttpContext ctx, UserManager<ApplicationUser> users, AppDbContext db) =>
            RunAsync(ctx, users, db, new(deploymentId, volumeId, fileId, epoch), saveId, async (writer, owner, scope, ct) =>
            {
                if (ordinal is < 0 or >= V8StagedObjectManifest.MaxChunks || sha256.Length != 64
                    || !string.Equals(ctx.Request.ContentType, "application/octet-stream", StringComparison.OrdinalIgnoreCase))
                    return Results.BadRequest();
                byte[] hash;
                try { hash = Convert.FromHexString(sha256); }
                catch (FormatException) { return Results.BadRequest(); }
                var body = await ReadAsync(ctx.Request, V8StagedObjectManifest.MaxChunkBytes, ct);
                return body is null ? Results.BadRequest()
                    : AdmissionResponse(await writer.StageOrdinalAsync(new(scope, saveId, ordinal, body.Length, hash),
                        owner, body, ct));
            }));

        routes.MapPost("/commit", (Guid volumeId, Guid fileId, Guid saveId, int epoch,
            HttpContext ctx, UserManager<ApplicationUser> users, AppDbContext db) =>
            RunAsync(ctx, users, db, new(deploymentId, volumeId, fileId, epoch), saveId, async (writer, owner, scope, ct) =>
            {
                V8AdmissionPlan? plan;
                V8StagedObjectReference[]? chunks;
                if (named)
                {
                    var request = await ReadJsonAsync<NamedCommitRequest>(ctx.Request, ct);
                    plan = request?.Plan?.Bind(scope, saveId, nameParentDepth);
                    chunks = request?.Chunks;
                }
                else if (signed)
                {
                    var request = await ReadJsonAsync<SignedCommitRequest>(ctx.Request, ct);
                    plan = request?.Plan?.Bind(scope, saveId);
                    chunks = request?.Chunks;
                }
                else
                {
                    var request = await ReadJsonAsync<CommitRequest>(ctx.Request, ct);
                    plan = request?.Plan?.Bind(scope, saveId);
                    chunks = request?.Chunks;
                }
                if (plan is null || chunks is null) return Results.BadRequest();
                var result = await writer.PublishAsync(plan, owner, new(saveId, chunks), ct);
                return result.Status switch
                {
                    V8DescriptorWriteResult.Written or V8DescriptorWriteResult.AlreadyWritten
                        when result.OriginalGeneration is long generation =>
                        Results.Ok(new CommitReceipt(generation, result.Status == V8DescriptorWriteResult.AlreadyWritten)),
                    V8DescriptorWriteResult.Denied => Results.NotFound(),
                    V8DescriptorWriteResult.Conflict => Results.Conflict(),
                    V8DescriptorWriteResult.Invalid => Results.BadRequest(),
                    _ => Results.StatusCode(StatusCodes.Status500InternalServerError),
                };
            }));

        async Task<IResult> RunAsync(HttpContext ctx, UserManager<ApplicationUser> users, AppDbContext db,
            V8FileDekContext scope, Guid saveId,
            Func<V8AdmittedObjectStaging, string, V8FileDekContext, CancellationToken, Task<IResult>> operation)
        {
            ctx.Response.Headers.CacheControl = "no-store";
            if (!ctx.Request.IsHttps || scope.VolumeId == Guid.Empty || scope.FileId == Guid.Empty
                || saveId == Guid.Empty || scope.KeyEpoch < 1) return Results.BadRequest();
            var account = await V8SigningIdentityEndpoints.ResolveCurrentAccountAsync(users, ctx);
            if (account is null) return Results.Unauthorized();
            var writer = new V8AdmittedObjectStaging(new V8DurableUploadAdmission(db, policy), new V8FileDescriptorStore(db), storage);
            try { return await operation(writer, account.Id, scope, ctx.RequestAborted); }
            catch (IOException) when (!ctx.RequestAborted.IsCancellationRequested)
            { return Results.StatusCode(StatusCodes.Status503ServiceUnavailable); }
        }
    }

    private static IResult AdmissionResponse(V8AdmissionResult status) => status switch
    {
        V8AdmissionResult.Bound or V8AdmissionResult.AlreadyBound => Results.NoContent(),
        V8AdmissionResult.Invalid => Results.BadRequest(),
        V8AdmissionResult.Denied => Results.NotFound(),
        V8AdmissionResult.Capacity => Results.StatusCode(StatusCodes.Status429TooManyRequests),
        _ => Results.Conflict(),
    };

    private static async Task<T?> ReadJsonAsync<T>(HttpRequest request, CancellationToken ct) where T : class
    {
        if (!request.HasJsonContentType()) return null;
        var bytes = await ReadAsync(request, MaxJson, ct);
        if (bytes is null) return null;
        try { return JsonSerializer.Deserialize<T>(bytes, Wire); }
        catch (JsonException) { return null; }
    }

    private static async Task<byte[]?> ReadAsync(HttpRequest request, int max, CancellationToken ct)
    {
        if (request.ContentLength is not long size || size is < 1 || size > max) return null;
        var bytes = new byte[(int)size];
        try { await request.Body.ReadExactlyAsync(bytes, ct); }
        catch (EndOfStreamException) { return null; }
        return bytes;
    }
}
