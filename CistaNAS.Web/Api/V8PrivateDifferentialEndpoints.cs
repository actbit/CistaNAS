using System.Net;
using System.Security.Claims;
using System.Text.Json;
using System.Text.Json.Serialization;
using Amazon.S3;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Api;

/// <summary>Explicitly selected private owner file capability. It is not
/// registered by normal Program or exposed to receivers.</summary>
internal static class V8PrivateDifferentialEndpoints
{
    private static readonly JsonSerializerOptions IntentJson = new(JsonSerializerDefaults.Web)
    {
        MaxDepth = 12, PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        AllowDuplicateProperties = false, NumberHandling = JsonNumberHandling.Strict,
    };
    internal static void MapPrivateNamedDifferentialReplacement(this IEndpointRouteBuilder app,
        V8FileDekContext file, V8SlotSignerPin pin, Func<AppDbContext> open, IStorageProvider objects,
        bool explicitlyEnabled, V8SequentialWriterDrain? writerDrain = null, V8DeltaWriteLimits? writeLimits = null)
        => Map(app, file, pin, open, objects, explicitlyEnabled, writerDrain, writeLimits, volumeScoped: false);

    internal static void MapPrivateVolumeDifferentialReplacement(this IEndpointRouteBuilder app,
        V8OwnerBootstrapScope scope, V8SlotSignerPin pin, Func<AppDbContext> open, IStorageProvider objects,
        bool explicitlyEnabled, V8SequentialWriterDrain? writerDrain = null, V8DeltaWriteLimits? writeLimits = null)
    {
        if (!explicitlyEnabled) return;
        if (scope.ProtocolVersion != 8 || scope.OwnerId != pin.UserId)
            throw new ArgumentException("The explicit private differential volume owner is required.");
        Map(app, new(scope.DeploymentId, scope.VolumeId, Guid.Empty, scope.KeyEpoch), pin, open, objects,
            true, writerDrain, writeLimits, volumeScoped: true);
    }

    internal static void MapPrivateResolvedDifferentialReplacement(this IEndpointRouteBuilder app,
        Guid deploymentId, Func<AppDbContext> open, IStorageProvider objects, bool explicitlyEnabled,
        V8SequentialWriterDrain? writerDrain = null, V8DeltaWriteLimits? writeLimits = null)
    {
        if (!explicitlyEnabled) return;
        Map(app, new(deploymentId, Guid.Empty, Guid.Empty, 1), null, open, objects,
            true, writerDrain, writeLimits, volumeScoped: true, resolved: true);
    }

    internal static void MapNormalResolvedDifferentialReplacement(this IEndpointRouteBuilder app,
        Guid deploymentId, Func<AppDbContext> open, IStorageProvider objects, bool explicitlyEnabled,
        V8SequentialWriterDrain writerDrain, V8DeltaWriteLimits? writeLimits = null)
    {
        if (!explicitlyEnabled) return;
        ArgumentNullException.ThrowIfNull(writerDrain);
        Map(app, new(deploymentId, Guid.Empty, Guid.Empty, 1), null, open, objects,
            true, writerDrain, writeLimits, volumeScoped: true, resolved: true, normalTransport: true);
    }

    private static void Map(IEndpointRouteBuilder app, V8FileDekContext configured, V8SlotSignerPin? pin,
        Func<AppDbContext> open, IStorageProvider objects, bool explicitlyEnabled,
        V8SequentialWriterDrain? writerDrain, V8DeltaWriteLimits? writeLimits, bool volumeScoped, bool resolved = false, bool normalTransport = false)
    {
        if (!explicitlyEnabled) return;
        if (normalTransport && !resolved) throw new ArgumentException("Normal transport requires a resolved owner scope.");
        if (configured.DeploymentId == Guid.Empty || configured.KeyEpoch < 1 || !objects.SupportsImmutableCreate
            || resolved && (!volumeScoped || pin is not null)
            || !resolved && (configured.VolumeId == Guid.Empty || !volumeScoped && configured.FileId == Guid.Empty
                || string.IsNullOrWhiteSpace(pin?.UserId)))
            throw new ArgumentException("An exact private immutable owner-file capability is required.");
        var policy = writeLimits ?? V8DeltaWriteLimits.Default;
        var drain = V8OwnerWriteLifecycle.Bind(app, writerDrain);
        var root = app.MapGroup(resolved ? (normalTransport ? V8PrivateDifferentialHttp.NormalResolvedRoute : V8PrivateDifferentialHttp.ResolvedRoute) + V8SequentialReplacementHttp.ResolvedVolumeRoutePattern
            : V8PrivateDifferentialHttp.Route)
            .RequireAuthorization(new AuthorizeAttribute { AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme });
        if (normalTransport) root.RequireRateLimiting("v8-transfer");
        root.AddEndpointFilter(async (context, next) =>
        {
            var http = context.HttpContext;
            http.Response.Headers.CacheControl = "no-store";
            if (!http.Request.IsHttps || !normalTransport && !IPAddress.IsLoopback(http.Connection.RemoteIpAddress ?? IPAddress.None))
                return Results.NotFound();
            if (resolved)
            {
                if (!await V8ResolvedOwnerRequest.TryBindAsync(http, configured.DeploymentId, open))
                    return Results.NotFound();
            }
            else if (http.User.FindFirstValue(ClaimTypes.NameIdentifier) != pin!.UserId)
                return Results.NotFound();
            using var lease = drain.TryEnter();
            if (lease is null) return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            try { return await next(context); }
            catch (Exception ex) when (ex is InvalidDataException or JsonException or EndOfStreamException)
            { return Results.Conflict(); }
            catch (Exception ex) when (!http.RequestAborted.IsCancellationRequested
                && ex is IOException or HttpRequestException or AmazonS3Exception)
            { return Results.StatusCode(StatusCodes.Status503ServiceUnavailable); }
        });

        V8SlotSignerPin Pin(HttpContext http) => resolved ? V8ResolvedOwnerRequest.Get(http).Pin : pin!;
        if (volumeScoped)
        {
            root.MapGet("/volume-capability", async Task<IResult> (HttpContext http, Guid volume, CancellationToken ct) =>
            {
                var scope = resolved ? V8ResolvedOwnerRequest.Get(http).File : configured;
                if (volume != scope.VolumeId) return Results.NotFound();
                await using var db = open();
                var owner = Pin(http).UserId;
                if (!await db.V8VolumeAuthorities.AsNoTracking().AnyAsync(v =>
                    v.DeploymentId == scope.DeploymentId && v.VolumeId == scope.VolumeId
                    && v.KeyEpoch == scope.KeyEpoch && v.ProtocolVersion == 8
                    && v.OwnerId == owner && !v.IsRetired, ct))
                    return Results.NotFound();
                return Results.Ok(new V8PrivateDifferentialVolumeCapability(normalTransport ? V8PrivateDifferentialHttp.NormalResolvedVolumeCapabilityVersion : resolved ? V8PrivateDifferentialHttp.ResolvedVolumeCapabilityVersion
                    : V8PrivateDifferentialHttp.VolumeCapabilityVersion, new(scope.DeploymentId, scope.VolumeId, owner, 8, scope.KeyEpoch)));
            });
        }
        var api = volumeScoped ? root.MapGroup("/files/{fileId:guid}") : root;
        V8FileDekContext File(HttpContext http)
        {
            if (resolved)
            {
                var file = V8ResolvedOwnerRequest.Get(http).File;
                if (file.FileId == Guid.Empty) throw new InvalidDataException("A resolved differential file is required.");
                return file;
            }
            if (!volumeScoped) return configured;
            if (!Guid.TryParse(http.Request.RouteValues["fileId"]?.ToString(), out var id) || id == Guid.Empty)
                throw new InvalidDataException("An exact file-scoped differential route is required.");
            return new(configured.DeploymentId, configured.VolumeId, id, configured.KeyEpoch);
        }

        api.MapGet("/capability", (HttpContext http, Guid volume, CancellationToken ct) => Capability(http, volume, 1, ct));
        api.MapGet("/capability-v2", (HttpContext http, Guid volume, CancellationToken ct) => Capability(http, volume, 2, ct));
        api.MapGet("/capability-v3", (HttpContext http, Guid volume, CancellationToken ct) => Capability(http, volume, 3, ct));
        async Task<IResult> Capability(HttpContext http, Guid volume, int version, CancellationToken ct)
        {
            var file = File(http);
            if (volume != file.VolumeId || resolved && version != 3) return Results.NotFound();
            await using var db = open();
            var row = await db.Set<V8FileDescriptorRecord>().AsNoTracking().SingleOrDefaultAsync(r =>
                r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId
                && r.KeyEpoch == file.KeyEpoch, ct);
            if (row is null || row.Generation is < 2 or >= V8DeltaSavePreparation.MaxGeneration)
                return Results.NotFound();
            var current = new V8PinnedReadScope(file, row.Generation);
            long maxLength = version >= 2 ? policy.MaxPlainLength : Math.Min(policy.MaxPlainLength, V8DeltaSavePreparation.MaxLength);
            long? length = row.Generation == 2
                ? (await new V8SequentialCommittedReadService(db).DescribeNamedOwnAsync(current, Pin(http), ct))?.Reservation.Length
                : (await new V8DeltaCommittedStore(db, objects, Pin(http), policy).DescribeOwnAsync(current, ct))?.Intent.Length;
            if (length is null || length < 0 || length > maxLength) return Results.NotFound();
            var target = new V8PinnedReadScope(file, row.Generation + 1);
            return version >= 2
                ? Results.Ok(new V8PrivateDifferentialCapability(normalTransport ? V8PrivateDifferentialHttp.NormalResolvedChangedCapabilityVersion : resolved ? V8PrivateDifferentialHttp.ResolvedChangedCapabilityVersion
                    : version == 3 ? V8PrivateDifferentialHttp.ChangedCapabilityVersion : V8PrivateDifferentialHttp.CapabilityVersion,
                    target, maxLength, policy.MaxOverlayCandidates, version == 3 ? policy.MaxChangedChunks : 0))
                : Results.Ok(target);
        }

        // A private hint identifies the current predecessor's operation ID.
        // The client must verify the ordinary signed namespace and layout
        // independently; admission will recheck this exact predecessor.
        api.MapGet("/baseline/{generation:long}", async Task<IResult> (HttpContext http, long generation, CancellationToken ct) =>
        {
            if (generation is < 2 or >= V8DeltaSavePreparation.MaxGeneration) return Results.NotFound();
            var scope = new V8PinnedReadScope(File(http), generation);
            await using var db = open();
            Guid? save = generation == 2
                ? (await new V8SequentialCommittedReadService(db).DescribeNamedOwnAsync(scope, Pin(http), ct))?.Reservation.SaveId
                : (await new V8DeltaCommittedStore(db, objects, Pin(http), policy).DescribeOwnAsync(scope, ct))?.Intent.SaveId;
            return save is { } id && id != Guid.Empty
                ? Results.Ok(new V8PrivateDifferentialBaseline(scope, id)) : Results.NotFound();
        });

        api.MapPost("/overlay/{generation:long}/{baseline:guid}/{save:guid}/{candidate:guid}/{ordinal:int}", async Task<IResult> (
            HttpContext http, long generation, Guid baseline, Guid save, Guid candidate, int ordinal, CancellationToken ct) =>
        {
            var declaration = OverlayDeclaration(http, generation, baseline, save, candidate, ordinal);
            if (declaration is null || http.Request.ContentLength != V8DeltaOverlayPage.CiphertextBytes
                || !string.Equals(http.Request.ContentType, "application/octet-stream", StringComparison.OrdinalIgnoreCase))
                return Results.BadRequest();
            await using var db = open();
            await new V8DeltaCommittedStore(db, objects, Pin(http), policy).StageOverlayPageAsync(declaration, http.Request.Body, ct);
            return Results.NoContent();
        });

        api.MapGet("/overlay/{generation:long}/{baseline:guid}/{save:guid}/{candidate:guid}/{ordinal:int}", async Task<IResult> (
            HttpContext http, long generation, Guid baseline, Guid save, Guid candidate, int ordinal, CancellationToken ct) =>
        {
            var declaration = OverlayDeclaration(http, generation, baseline, save, candidate, ordinal);
            if (declaration is null) return Results.BadRequest();
            await using var db = open();
            byte[] body = await new V8DeltaCommittedStore(db, objects, Pin(http), policy).ReadOverlayPageAsync(declaration, ct);
            // Only encrypted bytes leave the store; the client validates hash
            // and authenticated page coordinate before exposing plaintext.
            return Results.Bytes(body, "application/octet-stream");
        });

        V8DeltaOverlayDeclaration? OverlayDeclaration(HttpContext http, long generation, Guid baseline, Guid save, Guid candidate, int ordinal)
        {
            if (!http.Request.Headers.TryGetValue(V8PrivateDifferentialHttp.HashHeader, out var header)
                || header.Count != 1 || header[0] is not { } hash) return null;
            var d = new V8DeltaOverlayDeclaration(new(new(File(http), generation), baseline, save, candidate, ordinal), hash);
            return V8DeltaOverlayPage.Valid(d) ? d : null;
        }

        api.MapPost("/draft/begin", async Task<IResult> (HttpContext http, CancellationToken ct) =>
        {
            if (!ValidJson(http)) return Results.BadRequest();
            var plan = await http.Request.ReadFromJsonAsync<V8DeltaDraftPlan>(IntentJson, ct);
            if (plan?.Target is not { } target || target.File != File(http)
                || target.ContentGeneration is < 3 or > V8DeltaSavePreparation.MaxGeneration)
                return Results.NotFound();
            await using var db = open();
            await new V8DeltaCommittedStore(db, objects, Pin(http), policy).BeginDraftAsync(plan, ct);
            return Results.NoContent();
        });

        api.MapPost("/draft/stage/{generation:long}/{save:guid}/{ordinal:int}/{revision:int}", async Task<IResult> (
            HttpContext http, long generation, Guid save, int ordinal, int revision, CancellationToken ct) =>
        {
            if (generation is < 3 or > V8DeltaSavePreparation.MaxGeneration || save == Guid.Empty
                || ordinal is < 0 or >= V8DeltaSavePreparation.MaxSupportedChunks || revision is < 0 or > 32
                || http.Request.ContentLength is not (> 0 and <= V8PrivateDifferentialHttp.MaxChunkBody)
                || !string.Equals(http.Request.ContentType, "application/octet-stream", StringComparison.OrdinalIgnoreCase)
                || !http.Request.Headers.TryGetValue(V8PrivateDifferentialHttp.HashHeader, out var header)
                || header.Count != 1 || header[0] is not { Length: 64 } hash)
                return Results.BadRequest();
            await using var db = open();
            await new V8DeltaCommittedStore(db, objects, Pin(http), policy).StageDraftChunkAsync(new(File(http), generation), save,
                new(ordinal, revision, (int)http.Request.ContentLength.Value, hash, true), http.Request.Body, ct);
            return Results.NoContent();
        });

        api.MapPost("/draft/final-compact", async Task<IResult> (HttpContext http, CancellationToken ct) =>
        {
            if (!ValidJson(http)) return Results.BadRequest();
            var header = await http.Request.ReadFromJsonAsync<V8DeltaDraftFinalHeader>(IntentJson, ct);
            if (header?.Target is not { } target || target.File != File(http)
                || target.ContentGeneration is < 3 or > V8DeltaSavePreparation.MaxGeneration)
                return Results.NotFound();
            await using var db = open();
            return Results.Ok(await new V8DeltaCommittedStore(db, objects, Pin(http), policy).FinalizeCompactDraftAsync(header, ct));
        });

        api.MapPost("/draft/final", async Task<IResult> (HttpContext http, CancellationToken ct) =>
        {
            if (!ValidJson(http)) return Results.BadRequest();
            var intent = await http.Request.ReadFromJsonAsync<V8DeltaIntent>(IntentJson, ct);
            if (!Matches(http, intent)) return Results.NotFound();
            await using var db = open();
            return Results.Ok(await new V8DeltaCommittedStore(db, objects, Pin(http), policy).FinalizeDraftAsync(intent!, ct));
        });

        api.MapPost("/begin", async Task<IResult> (HttpContext http, CancellationToken ct) =>
        {
            if (!ValidJson(http)) return Results.BadRequest();
            var intent = await http.Request.ReadFromJsonAsync<V8DeltaIntent>(IntentJson, ct);
            if (!Matches(http, intent)) return Results.NotFound();
            await using var db = open();
            await new V8DeltaCommittedStore(db, objects, Pin(http), policy).BeginAsync(intent!, ct);
            return Results.NoContent();
        });

        api.MapPost("/stage/{generation:long}/{save:guid}/{ordinal:int}", async Task<IResult> (
            HttpContext http, long generation, Guid save, int ordinal, CancellationToken ct) =>
        {
            if (generation is < 3 or > V8DeltaSavePreparation.MaxGeneration || save == Guid.Empty
                || ordinal is < 0 or >= V8DeltaSavePreparation.MaxSupportedChunks
                || http.Request.ContentLength is not (> 0 and <= V8PrivateDifferentialHttp.MaxChunkBody)
                || !string.Equals(http.Request.ContentType, "application/octet-stream", StringComparison.OrdinalIgnoreCase))
                return Results.BadRequest();
            await using var db = open();
            var service = new V8DeltaCommittedStore(db, objects, Pin(http), policy);
            var intent = await service.LoadBoundIntentAsync(new(File(http), generation), save, ct);
            if (intent is null || ordinal >= intent.Chunks.Count || !intent.Chunks[ordinal].Changed)
                return Results.NotFound();
            if (http.Request.ContentLength != intent.Chunks[ordinal].CiphertextLength) return Results.Conflict();
            await service.StageChunkAsync(intent, ordinal, http.Request.Body, ct);
            return Results.NoContent();
        });

        api.MapPost("/final", async Task<IResult> (HttpContext http, CancellationToken ct) =>
        {
            if (!ValidJson(http)) return Results.BadRequest();
            var intent = await http.Request.ReadFromJsonAsync<V8DeltaIntent>(IntentJson, ct);
            if (!Matches(http, intent)) return Results.NotFound();
            await using var db = open();
            var service = new V8DeltaCommittedStore(db, objects, Pin(http), policy);
            if (await service.LoadBoundIntentAsync(intent!.Target, intent.SaveId, ct) is null)
                return Results.NotFound();
            return Results.Ok(await service.FinalizeAsync(intent, ct));
        });

        bool Matches(HttpContext http, V8DeltaIntent? intent) => intent?.Target is { } target && target.File == File(http)
            && target.ContentGeneration is >= 3 and <= V8DeltaSavePreparation.MaxGeneration;
        static bool ValidJson(HttpContext http) => http.Request.ContentLength is (> 0 and <= V8PrivateDifferentialHttp.MaxIntentBytes)
            && http.Request.HasJsonContentType();
    }
}
