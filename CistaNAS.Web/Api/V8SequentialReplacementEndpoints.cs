using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;

namespace CistaNAS.Web.Api;

// Internal opt-in binding only. No startup registration. Callers must supply the
// independently established single-file authority; never infer it from body fields.
internal static class V8SequentialReplacementEndpoints
{
    private static readonly JsonSerializerOptions CompactJson = new(JsonSerializerDefaults.Web)
    {
        MaxDepth = 12, PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, AllowDuplicateProperties = false, NumberHandling = JsonNumberHandling.Strict,
    };
    internal static void MapPrivateSequentialReplacement(this IEndpointRouteBuilder app, V8PinnedReadScope target, V8SlotSignerPin pin,
        Func<AppDbContext> open, IStorageProvider objects, bool explicitlyEnabled, V8SequentialWriterDrain? writerDrain = null, V8SequentialWriteLimits? writeLimits = null)
        => MapCore(app, target, pin, open, objects, explicitlyEnabled, named: false, writerDrain: writerDrain, writeLimits: writeLimits);

    internal static void MapPrivateNamedSequentialReplacement(this IEndpointRouteBuilder app, V8PinnedReadScope target,
        V8SlotSignerPin pin, Func<AppDbContext> open, IStorageProvider objects, bool explicitlyEnabled,
        bool enableSecondNamedReplacement = false, V8SequentialWriterDrain? writerDrain = null,
        bool enableBoundedNamedHistory = false, V8SequentialWriteLimits? writeLimits = null)
        => MapCore(app, target, pin, open, objects, explicitlyEnabled, named: true,
            enableSecondNamedReplacement: enableSecondNamedReplacement, writerDrain: writerDrain,
            enableBoundedNamedHistory: enableBoundedNamedHistory, writeLimits: writeLimits);

    internal static void MapPrivateVolumeNamedSequentialBootstrap(this IEndpointRouteBuilder app,
        V8OwnerBootstrapScope scope, V8SlotSignerPin pin, Func<AppDbContext> open, IStorageProvider objects,
        bool explicitlyEnabled, V8SequentialWriterDrain? writerDrain = null, V8SequentialWriteLimits? writeLimits = null)
    {
        if (!explicitlyEnabled) return;
        if (scope.ProtocolVersion != 8 || scope.OwnerId != pin.UserId)
            throw new ArgumentException("The explicit private sequential bootstrap owner is required.");
        MapCore(app, new(new(scope.DeploymentId, scope.VolumeId, Guid.Empty, scope.KeyEpoch), 2), pin,
            open, objects, true, named: true, writerDrain: writerDrain, writeLimits: writeLimits, volumeScoped: true);
    }

    internal static void MapPrivateVolumeNamedSequentialInitial(this IEndpointRouteBuilder app,
        V8OwnerBootstrapScope scope, V8SlotSignerPin pin, Func<AppDbContext> open, IStorageProvider objects,
        bool explicitlyEnabled, V8SequentialWriterDrain? writerDrain = null, V8SequentialWriteLimits? writeLimits = null, V8InitialOverlayWriteLimits? initialOverlayLimits = null)
    {
        if (!explicitlyEnabled) return;
        if (scope.ProtocolVersion != 8 || scope.OwnerId != pin.UserId)
            throw new ArgumentException("The explicit private named initial stream owner is required.");
        MapCore(app, new(new(scope.DeploymentId, scope.VolumeId, Guid.Empty, scope.KeyEpoch), 1), pin,
            open, objects, true, named: true, writerDrain: writerDrain, writeLimits: writeLimits,
            volumeScoped: true, initialNamed: true, initialOverlayLimits: initialOverlayLimits);
    }

    internal static void MapPrivateNamedInitialStreamContinuation(this IEndpointRouteBuilder app,
        V8PinnedReadScope target, V8SlotSignerPin pin, Func<AppDbContext> open, IStorageProvider objects,
        bool explicitlyEnabled, V8SequentialWriterDrain? writerDrain = null, V8SequentialWriteLimits? writeLimits = null)
        => MapCore(app, target, pin, open, objects, explicitlyEnabled, named: true, writerDrain: writerDrain,
            writeLimits: writeLimits, initialContinuation: true);

    internal static void MapPrivateVolumeNamedInitialStreamContinuation(this IEndpointRouteBuilder app,
        V8OwnerBootstrapScope scope, V8SlotSignerPin pin, Func<AppDbContext> open, IStorageProvider objects,
        bool explicitlyEnabled, V8SequentialWriterDrain? writerDrain = null, V8SequentialWriteLimits? writeLimits = null)
    {
        if (!explicitlyEnabled) return;
        if (scope.ProtocolVersion != 8 || scope.OwnerId != pin.UserId)
            throw new ArgumentException("The explicit private initial stream continuation owner is required.");
        MapCore(app, new(new(scope.DeploymentId, scope.VolumeId, Guid.Empty, scope.KeyEpoch), 2), pin,
            open, objects, true, named: true, writerDrain: writerDrain, writeLimits: writeLimits,
            volumeScoped: true, initialContinuation: true);
    }

    internal static void MapPrivateResolvedSequentialStreams(this IEndpointRouteBuilder app, Guid deploymentId,
        Func<AppDbContext> open, IStorageProvider objects, bool explicitlyEnabled,
        V8SequentialWriterDrain? writerDrain = null, V8SequentialWriteLimits? writeLimits = null,
        V8InitialOverlayWriteLimits? initialOverlayLimits = null)
    {
        if (!explicitlyEnabled) return;
        MapCore(app, new(new(deploymentId, Guid.Empty, Guid.Empty, 1), 1), null,
            open, objects, true, named: true, writerDrain: writerDrain, writeLimits: writeLimits,
            volumeScoped: true, initialNamed: true, initialOverlayLimits: initialOverlayLimits, resolved: true);
        MapCore(app, new(new(deploymentId, Guid.Empty, Guid.Empty, 1), 2), null,
            open, objects, true, named: true, writerDrain: writerDrain, writeLimits: writeLimits,
            volumeScoped: true, initialContinuation: true, resolved: true);
    }

    // Candidate normal wire: only a caller with an admitted writer lifecycle
    // may explicitly map these routes. Not registered by stock Program yet.
    internal static void MapNormalResolvedSequentialStreams(this IEndpointRouteBuilder app, Guid deploymentId,
        Func<AppDbContext> open, IStorageProvider objects, bool explicitlyEnabled, V8SequentialWriterDrain writerDrain,
        V8SequentialWriteLimits? writeLimits = null, V8InitialOverlayWriteLimits? initialOverlayLimits = null)
    {
        if (!explicitlyEnabled) return;
        ArgumentNullException.ThrowIfNull(writerDrain);
        MapCore(app, new(new(deploymentId, Guid.Empty, Guid.Empty, 1), 1), null,
            open, objects, true, named: true, writerDrain: writerDrain, writeLimits: writeLimits,
            volumeScoped: true, initialNamed: true, initialOverlayLimits: initialOverlayLimits, resolved: true, normalTransport: true);
        MapCore(app, new(new(deploymentId, Guid.Empty, Guid.Empty, 1), 2), null,
            open, objects, true, named: true, writerDrain: writerDrain, writeLimits: writeLimits,
            volumeScoped: true, initialContinuation: true, resolved: true, normalTransport: true);
    }

    private static void MapCore(IEndpointRouteBuilder app, V8PinnedReadScope configured, V8SlotSignerPin? pin,
        Func<AppDbContext> open, IStorageProvider objects, bool explicitlyEnabled, bool named, bool enableSecondNamedReplacement = false,
        V8SequentialWriterDrain? writerDrain = null, bool enableBoundedNamedHistory = false, V8SequentialWriteLimits? writeLimits = null, bool volumeScoped = false, bool initialNamed = false, bool initialContinuation = false, V8InitialOverlayWriteLimits? initialOverlayLimits = null, bool resolved = false, bool normalTransport = false)
    {
        if (!explicitlyEnabled) return;
        if (normalTransport && !resolved) throw new ArgumentException("Normal transport requires a resolved owner scope.");
        var policy = writeLimits ?? V8SequentialWriteLimits.Default;
        if (initialOverlayLimits is not null && (!initialNamed || initialOverlayLimits.MaxPlainLength > policy.MaxPlainLength
            || initialOverlayLimits.MaxDrafts > policy.MaxStreamedInitialRoots))
            throw new ArgumentException("The private initial overlay requires the exact bounded named initial stream host.");
        if (configured is not { ContentGeneration: >= 1, File: { } file }
            || initialNamed != (configured.ContentGeneration == 1)
            || file.DeploymentId == Guid.Empty || file.KeyEpoch < 1
            || resolved && (!volumeScoped || !initialNamed && !initialContinuation || pin is not null || !objects.SupportsImmutableCreate)
            || !resolved && (file.VolumeId == Guid.Empty || !volumeScoped && file.FileId == Guid.Empty || string.IsNullOrWhiteSpace(pin?.UserId)))
            throw new ArgumentException("A single authorized existing-file capability is required.", nameof(configured));
        if (initialContinuation && (!named || initialNamed || configured.ContentGeneration != 2
            || enableSecondNamedReplacement || enableBoundedNamedHistory || policy.MaxInitialNamedRoots != 2))
            throw new ArgumentException("The explicit initial-stream continuation requires the exact existing file and G2 target.");
        if (enableSecondNamedReplacement && (!named || configured.ContentGeneration != 3))
            throw new ArgumentException("The second named replacement requires the exact G3 target.", nameof(configured));
        if (enableBoundedNamedHistory && (!named || enableSecondNamedReplacement
            || configured.ContentGeneration is < 4 or > V8SequentialNamedLineage.MaxNamedContentGeneration))
            throw new ArgumentException("The private bounded named history requires an exact supported later target.", nameof(configured));
        if (volumeScoped && (!named || configured.ContentGeneration != (initialNamed ? 1 : 2) || enableSecondNamedReplacement || enableBoundedNamedHistory)
            || initialNamed && (!volumeScoped || policy.MaxInitialNamedRoots != 2))
            throw new ArgumentException("A scoped sequential bootstrap may publish only G2.");
        // The host may supply one shared lifecycle object when binding these
        // routes. Closing it permanently stops new mutation requests, including
        // retries, while existing requests retain their leases through provider I/O.
        var drain = V8OwnerWriteLifecycle.Bind(app, writerDrain);
        bool volumePath = initialNamed || initialContinuation && volumeScoped;
        var root = app.MapGroup(resolved
            ? (normalTransport ? (initialNamed ? V8SequentialReplacementHttp.NormalResolvedInitialRoute : V8SequentialReplacementHttp.NormalResolvedContinuationRoute)
                : (initialNamed ? V8SequentialReplacementHttp.ResolvedInitialRoute : V8SequentialReplacementHttp.ResolvedContinuationRoute))
                + V8SequentialReplacementHttp.ResolvedVolumeRoutePattern
            : initialNamed ? V8SequentialReplacementHttp.InitialRoute + "/volumes/{volumeId:guid}"
            : volumePath ? V8SequentialReplacementHttp.InitialContinuationRoute + "/volumes/{volumeId:guid}"
            : V8SequentialReplacementHttp.Route)
            .RequireAuthorization(new AuthorizeAttribute { AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme });
        if (normalTransport) root.RequireRateLimiting("v8-transfer");
        root.AddEndpointFilter(async (context, next) =>
        {
            HttpContext http = context.HttpContext;
            http.Response.Headers.CacheControl = "no-store";
            if (!http.Request.IsHttps || !normalTransport && !IPAddress.IsLoopback(http.Connection.RemoteIpAddress ?? IPAddress.None))
                return Results.NotFound();
            if (resolved)
            {
                if (!await V8ResolvedOwnerRequest.TryBindAsync(http, configured.File.DeploymentId, open))
                    return Results.NotFound();
            }
            else if (http.User.FindFirstValue(ClaimTypes.NameIdentifier) != pin!.UserId)
                return Results.NotFound();
            if (!resolved && volumePath)
            {
                if (!Guid.TryParse(http.Request.RouteValues["volumeId"]?.ToString(), out var volumeId) || volumeId != configured.File.VolumeId)
                    return Results.NotFound();
                await using var authDb = open();
                var ownerCard = await V8SequentialNamedLineage.ReadOwnerCardAsync(authDb, configured.File.DeploymentId,
                    pin!.UserId, http.RequestAborted);
                if (ownerCard is null || !string.Equals(ownerCard.Fingerprint, pin.Fingerprint, StringComparison.OrdinalIgnoreCase))
                    return Results.NotFound();
            }
            bool mutating = !HttpMethods.IsGet(http.Request.Method);
            using var lease = mutating ? drain.TryEnter() : null;
            if (mutating && lease is null) return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            try { return await next(context); }
            catch (Exception e) when (e is InvalidDataException or System.Text.Json.JsonException or EndOfStreamException)
            { return Results.Conflict(); }
        });
        var api = volumeScoped ? root.MapGroup("/files/{fileId:guid}") : root;
        V8SlotSignerPin Pin(HttpContext http) => resolved ? V8ResolvedOwnerRequest.Get(http).Pin : pin!;
        V8PinnedReadScope Target(HttpContext http)
        {
            if (resolved)
            {
                var target = V8ResolvedOwnerRequest.Get(http).File;
                if (target.FileId == Guid.Empty) throw new InvalidDataException("A resolved sequential file is required.");
                return new(target, initialNamed ? 1 : 2);
            }
            if (!volumeScoped) return configured;
            if (!Guid.TryParse(http.Request.RouteValues["fileId"]?.ToString(), out var id) || id == Guid.Empty)
                throw new InvalidDataException("An exact file-scoped sequential bootstrap route is required.");
            return new(new(configured.File.DeploymentId, configured.File.VolumeId, id, configured.File.KeyEpoch), initialNamed ? 1 : 2);
        }
        // Only explicitly enabled private hosts expose the unknown-length
        // G1 draft routes. They inherit the exact volume, owner pin, loopback,
        // HTTPS and writer-drain fence above.
        if (initialOverlayLimits is { } overlays)
        {
            api.MapGet("/overlay-capability", async Task<IResult> (HttpContext http, CancellationToken ct) =>
            {
                var target = Target(http);
                if (!drain.IsAccepting) return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
                await using var db = open();
                if (!await new V8FileDescriptorStore(db).OwnedCatalog(target.File.DeploymentId, target.File.VolumeId, Pin(http).UserId)
                    .AnyAsync(v => v.KeyEpoch == target.File.KeyEpoch, ct)
                    || await db.Set<V8FileDescriptorRecord>().AsNoTracking().AnyAsync(r => r.DeploymentId == target.File.DeploymentId
                        && r.VolumeId == target.File.VolumeId && r.FileId == target.File.FileId, ct))
                    return Results.NotFound();
                return Results.Ok(new V8PrivateInitialOverlayCapability(normalTransport ? V8SequentialReplacementHttp.NormalResolvedInitialOverlayCapabilityVersion : resolved ? V8SequentialReplacementHttp.ResolvedInitialOverlayCapabilityVersion : V8InitialOverlayHttp.CapabilityVersion, target,
                    overlays.MaxPlainLength, overlays.MaxCandidates));
            });
            api.MapPost("/overlay-begin", async Task<IResult> (HttpContext http, CancellationToken ct) =>
            {
                if (http.Request.ContentLength is not > 0 || http.Request.ContentLength > 12 * 1024) return Results.BadRequest();
                var request = await http.Request.ReadFromJsonAsync<V8InitialOverlayReservation>(CompactJson, ct);
                if (request?.Target != Target(http)) return Results.NotFound();
                await using var db = open();
                await new V8InitialOverlayStore(db, objects, Pin(http), overlays, normalTransport ? policy : null).BeginAsync(request, ct);
                return Results.NoContent();
            });
            api.MapPost("/overlay/{draft:guid}/{save:guid}/freeze", async Task<IResult>
                (HttpContext http, Guid draft, Guid save, long length, CancellationToken ct) =>
            {
                await using var db = open();
                var store = new V8InitialOverlayStore(db, objects, Pin(http), overlays, normalTransport ? policy : null);
                var request = await store.ResolveAsync(Target(http), draft, save, ct);
                if (request is null) return Results.NotFound();
                await store.FreezeAsync(request, length, ct);
                return Results.NoContent();
            });
            api.MapPut("/overlay/{draft:guid}/{save:guid}/{candidate:guid}/{ordinal:int}", async Task<IResult>
                (HttpContext http, Guid draft, Guid save, Guid candidate, int ordinal, CancellationToken ct) =>
            {
                if (http.Request.ContentLength != V8InitialOverlayPage.CiphertextBytes
                    || http.Request.Headers[V8InitialOverlayHttp.HashHeader].Count != 1)
                    return Results.BadRequest();
                var target = Target(http);
                var declaration = new V8InitialOverlayDeclaration(new(target, draft, save, candidate, ordinal),
                    http.Request.Headers[V8InitialOverlayHttp.HashHeader].ToString());
                if (!V8InitialOverlayPage.Valid(declaration)) return Results.BadRequest();
                await using var db = open();
                var store = new V8InitialOverlayStore(db, objects, Pin(http), overlays, normalTransport ? policy : null);
                var request = await store.ResolveAsync(target, draft, save, ct);
                if (request is null) return Results.NotFound();
                await store.StageAsync(request, declaration, http.Request.Body, ct);
                return Results.NoContent();
            });
            api.MapGet("/overlay/{draft:guid}/{save:guid}/{candidate:guid}/{ordinal:int}", async Task<IResult>
                (HttpContext http, Guid draft, Guid save, Guid candidate, int ordinal, CancellationToken ct) =>
            {
                if (http.Request.Headers[V8InitialOverlayHttp.HashHeader].Count != 1) return Results.BadRequest();
                var target = Target(http);
                var declaration = new V8InitialOverlayDeclaration(new(target, draft, save, candidate, ordinal),
                    http.Request.Headers[V8InitialOverlayHttp.HashHeader].ToString());
                if (!V8InitialOverlayPage.Valid(declaration)) return Results.BadRequest();
                await using var db = open();
                var store = new V8InitialOverlayStore(db, objects, Pin(http), overlays, normalTransport ? policy : null);
                var request = await store.ResolveAsync(target, draft, save, ct);
                if (request is null) return Results.NotFound();
                return Results.Bytes(await store.ReadAsync(request, declaration, ct), "application/octet-stream");
            });
        }
        // Read-only hint for the already explicitly bound private named writer.
        // It is not a reservation, a new authority, or a normal Program route.
        if (named) api.MapGet("/capability", async Task<IResult> (HttpContext http, Guid volume, CancellationToken ct) =>
        {
            var target = Target(http);
            if (volume != target.File.VolumeId) return Results.NotFound();
            if (!drain.IsAccepting) return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            await using var db = open();
            var card = await V8SequentialNamedLineage.ReadOwnerCardAsync(db, target.File.DeploymentId, Pin(http).UserId, ct);
            if (card is null || !string.Equals(card.Fingerprint, Pin(http).Fingerprint, StringComparison.OrdinalIgnoreCase))
                return Results.NotFound();
            if (initialNamed)
            {
                if (!await new V8FileDescriptorStore(db).OwnedCatalog(target.File.DeploymentId, target.File.VolumeId,
                        Pin(http).UserId).AnyAsync(v => v.KeyEpoch == target.File.KeyEpoch, ct)
                    || await db.Set<V8FileDescriptorRecord>().AsNoTracking().AnyAsync(f => f.DeploymentId == target.File.DeploymentId
                        && f.VolumeId == target.File.VolumeId && f.FileId == target.File.FileId, ct)) return Results.NotFound();
                return Results.Ok(new V8PrivateSequentialCapability(normalTransport ? V8SequentialReplacementHttp.NormalResolvedInitialCapabilityVersion : resolved ? V8SequentialReplacementHttp.ResolvedInitialCapabilityVersion : V8SequentialReplacementHttp.InitialCapabilityVersion,
                    target, policy.MaxPlainLength));
            }
            var previous = new V8PinnedReadScope(target.File, target.ContentGeneration - 1);
            if (initialContinuation)
            {
                if (await new V8SequentialCommittedReadService(db).DescribeNamedOwnAsync(previous, Pin(http), ct)
                    is not { Reservation.InitialName: not null }) return Results.NotFound();
            }
            else if (previous.ContentGeneration == 1)
            {
                var descriptor = await new V8FileDescriptorStore(db).ReadCommittedOwnAsync(previous.File,
                    Pin(http).UserId, 1, ct);
                if (descriptor is not { HasAtomicOwnerProof: true } || descriptor.Manifest?.HasAnyNameLineage != true)
                    return Results.NotFound();
            }
            else if (await new V8SequentialCommittedReadService(db).DescribeNamedOwnAsync(previous, Pin(http), ct) is null)
                return Results.NotFound();
            return Results.Ok(new V8PrivateSequentialCapability(normalTransport ? V8SequentialReplacementHttp.NormalResolvedContinuationCapabilityVersion : resolved ? V8SequentialReplacementHttp.ResolvedContinuationCapabilityVersion : initialContinuation && volumeScoped
                ? V8SequentialReplacementHttp.InitialContinuationCapabilityVersion : V8SequentialReplacementHttp.NamedCapabilityVersion,
                target, policy.MaxPlainLength));
        });
        api.MapPost("/begin", async Task<IResult> (HttpContext http, CancellationToken ct) =>
        {
            if (http.Request.ContentLength is not > 0 || http.Request.ContentLength > (initialNamed ? 12 * 1024 : 4096))
                return Results.BadRequest();
            var request = initialNamed ? await http.Request.ReadFromJsonAsync<V8SequentialReservation>(CompactJson, ct)
                : await http.Request.ReadFromJsonAsync<V8SequentialReservation>(ct);
            if (request?.Target != Target(http) || initialNamed != (request.InitialName is not null)) return Results.NotFound();
            await using var db = open();
            await new V8SequentialStagingService(db, objects, Pin(http).UserId, enableSecondNamedReplacement, enableBoundedNamedHistory, policy, enableNamedInitial: initialNamed, enableNamedInitialContinuation: initialContinuation).CreateAsync(request, ct);
            return Results.NoContent();
        });
        api.MapPost("/stage/{save:guid}/{ordinal:int}", async Task<IResult> (
            HttpContext http, Guid save, int ordinal, CancellationToken ct) =>
        {
            const int max = V8SequentialSavePreparation.PlainChunkLimit + 44;
            if (save == Guid.Empty || ordinal < 0 || ordinal >= V8SequentialSavePreparation.MaxSupportedObjects
                || http.Request.ContentLength is not (> 0 and <= max)
                || http.Request.Headers["X-Sequential-Cipher-Sha256"].Count != 1)
                return Results.BadRequest();
            await using var db = open();
            var binding = await LoadBoundAsync(http, db, Target(http), save, ct);
            if (binding is null) return Results.NotFound();
            var item = new V8SequentialObject(ordinal, (int)http.Request.ContentLength.Value,
                http.Request.Headers["X-Sequential-Cipher-Sha256"].ToString());
            byte[] payload = new byte[item.CiphertextLength];
            try
            {
                await http.Request.Body.ReadExactlyAsync(payload, ct);
                return Results.Ok(await new V8SequentialStagingService(db, objects, Pin(http).UserId, enableSecondNamedReplacement, enableBoundedNamedHistory, policy, enableNamedInitial: initialNamed, enableNamedInitialContinuation: initialContinuation)
                    .StageAsync(binding, item, payload, ct));
            }
            finally { CryptographicOperations.ZeroMemory(payload); }
        });
        api.MapPost("/final", async Task<IResult> (HttpContext http, CancellationToken ct) =>
        {
            // JSON may carry base64; the service still enforces the canonical 128 KiB intent.
            if (http.Request.ContentLength is not (> 0 and <= 192 * 1024)) return Results.BadRequest();
            var intent = await http.Request.ReadFromJsonAsync<V8SequentialCommitIntent>(ct);
            if (intent?.Reservation?.Target != Target(http)) return Results.NotFound();
            return await FinalizeAsync(http, intent, ct);
        });
        api.MapPost("/final-compact", async Task<IResult> (HttpContext http, CancellationToken ct) =>
        {
            if (http.Request.ContentLength is not > 0 || http.Request.ContentLength > (initialNamed ? 192 * 1024 : 8192)) return Results.BadRequest();
            var header = await http.Request.ReadFromJsonAsync<V8SequentialCompactFinal>(CompactJson, ct);
            if (header?.Reservation?.Target != Target(http)) return Results.NotFound();
            V8SequentialCommitIntent intent;
            await using (var binding = open())
            {
                if (!SameReservation(await LoadBoundAsync(http, binding, Target(http), header.Reservation.SaveId, ct), header.Reservation))
                    return Results.NotFound();
                intent = await new V8SequentialStagingService(binding, objects, Pin(http).UserId,
                    enableSecondNamedReplacement, enableBoundedNamedHistory, policy, enableNamedInitial: initialNamed, enableNamedInitialContinuation: initialContinuation).ReconstructCompactAsync(header, ct);
            }
            return await FinalizeAsync(http, intent, ct, compact: true);
        });
        async Task<IResult> FinalizeAsync(HttpContext http, V8SequentialCommitIntent intent, CancellationToken ct, bool compact = false)
        {
            await using (var admission = open())
                if (!SameReservation(await LoadBoundAsync(http, admission, intent.Reservation.Target, intent.Reservation.SaveId, ct), intent.Reservation))
                    return Results.NotFound();
            if (!await HasExactCommittedAsync(http, intent, ct))
            {
                try
                {
                    await using var ready = open();
                    await new V8SequentialStagingService(ready, objects, Pin(http).UserId, enableSecondNamedReplacement, enableBoundedNamedHistory, policy, enableNamedInitial: initialNamed, enableNamedInitialContinuation: initialContinuation).VerifyAndMarkReadyAsync(intent, ct, compact);
                }
                catch (InvalidDataException) when (!ct.IsCancellationRequested)
                {
                    // Readiness accepts only the configured predecessor. Allow a simultaneous exact finalize to finish;
                    // a different or unauthorized receipt is never used as a substitute.
                    if (!await HasExactCommittedAsync(http, intent, ct)) throw;
                }
            }
            await using var db = open();
            var publisher = new V8SequentialCommittedStore(db, Pin(http).UserId, enableSecondNamedReplacement, enableBoundedNamedHistory, initialContinuation);
            return Results.Ok(initialNamed ? await publisher.PublishNamedInitialAsync(intent, ct)
                : named ? await publisher.PublishNamedReplacementAsync(intent, ct) : await publisher.PublishUnnamedReplacementAsync(intent, ct));
        }
        api.MapGet("/current", async Task<IResult> (HttpContext http, CancellationToken ct) =>
        {
            await using var db = open();
            var current = await DescribeCurrentAsync(http, db, Target(http), ct);
            return current is null ? Results.NotFound() : Results.Ok(current);
        });
        api.MapGet("/current/{ordinal:int}", async Task<IResult> (HttpContext http, int ordinal, CancellationToken ct) =>
        {
            await using var db = open();
            var current = await DescribeCurrentAsync(http, db, Target(http), ct);
            if (current is null || ordinal < 0 || ordinal >= current.Objects.Count) return Results.NotFound();
            var payload = await objects.ReadAsync(V8SequentialStagingService.ObjectKey(current.Reservation, ordinal), ct);
            return payload is null || payload.Length != current.Objects[ordinal].CiphertextLength
                ? Results.NotFound() : Results.Bytes(payload, "application/octet-stream");
        });
        Task<V8SequentialCommitIntent?> DescribeCurrentAsync(HttpContext http, AppDbContext db, V8PinnedReadScope target, CancellationToken ct)
        {
            var reader = new V8SequentialCommittedReadService(db);
            return named ? reader.DescribeNamedOwnAsync(target, Pin(http), ct) : reader.DescribeOwnAsync(target, Pin(http), ct);
        }

        async Task<V8SequentialReservation?> LoadBoundAsync(HttpContext http, AppDbContext db, V8PinnedReadScope target, Guid save, CancellationToken ct)
        {
            var row = await V8SequentialCommitBinding.FindAdmissionAsync(db, target.File, save, ct);
            if (row is null || row.OwnerId != Pin(http).UserId || row.FormatVersion != 1
                || row.ExpectedGeneration != target.ContentGeneration - 1 || row.KeyEpoch != target.File.KeyEpoch
                || row.ExpectedPlaintextLength is < 0 or > V8SequentialSavePreparation.MaxSupportedPlainLength)
                return null;
            var name = V8SequentialInitialNameBinding.Decode(row.InitialAuthenticatedName);
            if (initialNamed != (name is not null) || initialNamed != (row.InitialAuthenticatedName is not null)) return null;
            var result = new V8SequentialReservation(target, save, row.ExpectedPlaintextLength, V8SequentialSavePreparation.PlainChunkLimit, name);
            return result.HasValidInitialNameShape ? result : null;
        }

        static bool SameReservation(V8SequentialReservation? actual, V8SequentialReservation expected)
            => actual is not null && actual.Target == expected.Target && actual.SaveId == expected.SaveId
                && actual.Length == expected.Length && actual.PlainChunkBytes == expected.PlainChunkBytes
                && JsonSerializer.SerializeToUtf8Bytes(actual.InitialName).AsSpan().SequenceEqual(JsonSerializer.SerializeToUtf8Bytes(expected.InitialName));

        async Task<bool> HasExactCommittedAsync(HttpContext http, V8SequentialCommitIntent supplied, CancellationToken ct)
        {
            await using var db = open();
            var current = await DescribeCurrentAsync(http, db, supplied.Reservation.Target, ct);
            return current is not null && CryptographicOperations.FixedTimeEquals(
                V8SequentialCommitBinding.Digest(current),
                V8SequentialCommitBinding.Digest(V8SequentialCommitBinding.Snapshot(supplied)));
        }
    }
}
