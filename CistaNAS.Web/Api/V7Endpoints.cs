using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V7;
using CistaNAS.Web.Crypto.V7;
using CistaNAS.Web.Models;
using CistaNAS.Web.Services;

namespace CistaNAS.Web.Api;

/// <summary>
/// v7 グループE2EEの通信ラッパーAPI。
/// Camellia envelope はHTTP本文だけに存在し、S3へは内側E2EE本文を渡す。
/// </summary>
public static class V7Endpoints
{
    public static IEndpointRouteBuilder MapV7Api(this IEndpointRouteBuilder api)
    {
        var transfer = api.MapGroup("/v7")
            .RequireAuthorization()
            .RequireRateLimiting("v7-transfer");
        var v7 = api.MapGroup("/v7")
            .RequireAuthorization()
            .RequireRateLimiting("api");

        var metadata = api.MapGroup("/v7")
            .RequireAuthorization()
            .RequireRateLimiting("v7-metadata-read");

        v7.MapGet("/group-volumes", async (
            V7TransportService service, HttpContext ctx) =>
            await Run(ctx, () => service.ListVolumesAsync(
                CurrentUsername(ctx), ctx.RequestAborted)));

        // グループE2EEボリュームの管理面も v7 に集約する。
        v7.MapPost("/groups/{groupName}/volume", async (
            string groupName, CreateGroupE2eeVolumeRequest request,
            V7TransportService service, HttpContext ctx) =>
            await Run(ctx, () => service.CreateGroupVolumeAsync(
                groupName, CurrentUsername(ctx), request, ctx.RequestAborted)));

        v7.MapGet("/groups/{groupName}/volume", async (
            string groupName, V7TransportService service, HttpContext ctx) =>
            await Run(ctx, () => service.GetVolumeAsync(
                groupName, CurrentUsername(ctx), ctx.RequestAborted)));

        v7.MapDelete("/groups/{groupName}/volume", async (
            string groupName, V7TransportService service, HttpContext ctx) =>
            await Run(ctx, () => service.DeleteVolumeAsync(
                groupName, CurrentUsername(ctx), ctx.RequestAborted)));

        v7.MapPost("/groups/{groupName}/volume/lock", async (
            string groupName, V7TransportService service, HttpContext ctx) =>
            await Run(ctx, () => service.LockVolumeAsync(
                groupName, CurrentUsername(ctx), ctx.RequestAborted)));

        transfer.MapPost("/groups/{groupName}/transport-key", async (
            string groupName, V7TransportKeyRequest request,
            V7TransportService service, HttpContext ctx) =>
            await Run(ctx, () => service.GetTransportKeyAsync(
                groupName, CurrentUsername(ctx), request, ctx.RequestAborted)));

        v7.MapGet("/groups/{groupName}/e2ee-key", async (
            string groupName, V7TransportService service, HttpContext ctx) =>
            await Run(ctx, () => service.GetE2eeWrappedKeyAsync(
                groupName, CurrentUsername(ctx), ctx.RequestAborted)));

        transfer.MapGet("/groups/{groupName}/group-key-info", async (
            string groupName, V7TransportService service, HttpContext ctx) =>
            await Run(ctx, () => service.GetGroupKeyInfoAsync(
                groupName, CurrentUsername(ctx), ctx.RequestAborted)));

        v7.MapGet("/groups/{groupName}/group-members", async (
            string groupName, V7TransportService service, HttpContext ctx) =>
            await Run(ctx, async () =>
            {
                var members = await service.GetGroupMembersWithPublicKeysAsync(
                    groupName, CurrentUsername(ctx), ctx.RequestAborted);
                return members.Select(member => new
                {
                    username = member.Username,
                    publicKey = member.PublicKey,
                    algorithm = member.PublicKey is null
                        ? null
                        : CistaNAS.Shared.Crypto.MlKemIdentityKey.DetectAlgorithm(
                            Convert.FromBase64String(member.PublicKey)),
                });
            }));

        v7.MapGet("/groups/{groupName}/member-public-keys", async (
            string groupName, V7TransportService service, HttpContext ctx) =>
            await Run(ctx, () => service.GetMemberPublicKeysAsync(
                groupName, CurrentUsername(ctx), ctx.RequestAborted)));

        v7.MapPost("/groups/{groupName}/add-wrapped-key", async (
            string groupName, E2eeAddWrappedKeyRequest request,
            V7TransportService service, HttpContext ctx) =>
            await Run(ctx, async () =>
            {
                await service.AddWrappedKeyAsync(
                    groupName, CurrentUsername(ctx), request, ctx.RequestAborted);
            }));

        v7.MapPost("/groups/{groupName}/add-wrapped-keys-batch", async (
            string groupName, AddE2eeWrappedKeysBatchRequest request,
            V7TransportService service, HttpContext ctx) =>
            await Run(ctx, async () => new
            {
                skippedUsers = await service.AddWrappedKeysBatchAsync(
                    groupName, CurrentUsername(ctx), request, ctx.RequestAborted),
            }));

        v7.MapPut("/groups/{groupName}/quota/{username}", async (
            string groupName, string username, E2eeSetQuotaRequest request,
            V7TransportService service, HttpContext ctx) =>
            await Run(ctx, async () =>
            {
                await service.SetQuotaAsync(
                    groupName, CurrentUsername(ctx), username, request, ctx.RequestAborted);
                return new { maxBytes = request.MaxBytes };
            }));

        v7.MapPost("/groups/{groupName}/revoke", async (
            string groupName, RevokeAccessRequest request, V7TransportService service, HttpContext ctx) =>
            await Run(ctx, () => service.RevokeAccessAsync(
                groupName, CurrentUsername(ctx), request.TargetUsername, ctx.RequestAborted)));

        v7.MapPost("/groups/{groupName}/rotate-group-key", async (
            string groupName, E2eeRotateGroupKeyRequest request,
            V7TransportService service, HttpContext ctx) =>
            await Run(ctx, async () => new
            {
                keyEpoch = request.NewEpoch,
                skippedUsers = await service.RotateGroupKeyAsync(
                    groupName, CurrentUsername(ctx), request, ctx.RequestAborted),
            }));

        v7.MapPost("/groups/{groupName}/rewrap-file-keys", async (
            string groupName, E2eeRewrapFileKeysRequest request,
            V7TransportService service, HttpContext ctx) =>
            await Run(ctx, async () =>
            {
                await service.RewrapFileKeysAsync(
                    groupName, CurrentUsername(ctx), request, ctx.RequestAborted);
                return new { rewrapped = request.Rewraps.Count };
            }));

        v7.MapGet("/groups/{groupName}/integrity", async (
            string groupName, V7TransportService service, HttpContext ctx) =>
            await Run(ctx, () => service.VerifyIntegrityAsync(
                groupName, CurrentUsername(ctx), ctx.RequestAborted)));

        v7.MapPost("/groups/{groupName}/repair/{fileId}", async (
            string groupName, string fileId, long? expectedRevision, V7TransportService service, HttpContext ctx) =>
            await Run(ctx, () => service.RepairAsync(
                groupName, CurrentUsername(ctx), fileId, expectedRevision, ctx.RequestAborted)));

        v7.MapPost("/groups/{groupName}/gc", async (
            string groupName, bool? dryRun, V7TransportService service, HttpContext ctx) =>
            await Run(ctx, () => service.CollectGarbageAsync(
                groupName, CurrentUsername(ctx), dryRun ?? true, ctx.RequestAborted)));

        v7.MapGet("/groups/{groupName}/stats", async (
            string groupName, V7TransportService service, HttpContext ctx) =>
            await Run(ctx, () => service.GetStatsAsync(
                groupName, CurrentUsername(ctx), ctx.RequestAborted)));

        v7.MapPost("/groups/{groupName}/mount", async (
            string groupName, V7TransportService service, HttpContext ctx) =>
            await Run(ctx, () => service.MountAsync(
                groupName, CurrentUsername(ctx), ctx.RequestAborted)));

        v7.MapPost("/groups/{groupName}/files", async (
            string groupName, E2eeCreateFileRequest request,
            V7TransportService service, HttpContext ctx) =>
            await Run(ctx, async () =>
            {
                var result = await service.CreateFileAsync(groupName, CurrentUsername(ctx), request, ctx.RequestAborted);
                if (service.UsesSaveReceipts(groupName))
                {
                    ctx.Response.Headers[CistaNAS.Shared.Crypto.E2eeTransferProtocol.SaveReceiptVersionHeader] = "1";
                    if (service.SaveAuthorityEpoch(groupName) is Guid epoch)
                        ctx.Response.Headers[CistaNAS.Shared.Crypto.E2eeTransferProtocol.SaveAuthorityEpochHeader] = epoch.ToString("N");
                }
                return result;
            }));

        metadata.MapGet("/groups/{groupName}/files", async (
            string groupName, V7TransportService service, HttpContext ctx) =>
            await Run(ctx, async () =>
            {
                var result = await service.ListFilesAsync(groupName, CurrentUsername(ctx), ctx.RequestAborted);
                if (service.UsesSaveReceipts(groupName))
                {
                    ctx.Response.Headers[CistaNAS.Shared.Crypto.E2eeTransferProtocol.SaveReceiptVersionHeader] = "1";
                    if (service.SaveAuthorityEpoch(groupName) is Guid epoch)
                        ctx.Response.Headers[CistaNAS.Shared.Crypto.E2eeTransferProtocol.SaveAuthorityEpochHeader] = epoch.ToString("N");
                }
                return result;
            }));

        metadata.MapGet("/groups/{groupName}/entries", async (
            string groupName, V7TransportService service, HttpContext ctx) =>
            await Run(ctx, async () =>
            {
                var result = await service.ListEntriesAsync(groupName, CurrentUsername(ctx), ctx.RequestAborted);
                if (service.UsesSaveReceipts(groupName))
                {
                    ctx.Response.Headers[CistaNAS.Shared.Crypto.E2eeTransferProtocol.SaveReceiptVersionHeader] = "1";
                    if (service.SaveAuthorityEpoch(groupName) is Guid epoch)
                        ctx.Response.Headers[CistaNAS.Shared.Crypto.E2eeTransferProtocol.SaveAuthorityEpochHeader] = epoch.ToString("N");
                }
                return result;
            }));

        v7.MapPost("/groups/{groupName}/directories", async (
            string groupName, E2eeCreateDirectoryRequest request,
            V7TransportService service, HttpContext ctx) =>
            await Run(ctx, () => service.CreateDirectoryAsync(
                groupName, CurrentUsername(ctx), request, ctx.RequestAborted)));

        v7.MapDelete("/groups/{groupName}/directories/{directoryId}", async (
            string groupName, string directoryId, long? expectedRevision,
            V7TransportService service, HttpContext ctx) =>
            await Run(ctx, () => service.DeleteDirectoryAsync(
                groupName, CurrentUsername(ctx), directoryId, expectedRevision,
                ctx.RequestAborted)));

        v7.MapPost("/groups/{groupName}/replace/{targetId}", async (
            string groupName, string targetId, E2eeMoveEntryRequest request,
            V7TransportService service, HttpContext ctx) =>
            await Run(ctx, () => service.ReplaceFileAsync(groupName, CurrentUsername(ctx),
                targetId, request, ctx.RequestAborted)));

        v7.MapPost("/groups/{groupName}/move", async (
            string groupName, E2eeMoveEntryRequest request,
            V7TransportService service, HttpContext ctx) =>
            await Run(ctx, () => service.MoveEntryAsync(
                groupName, CurrentUsername(ctx), request, ctx.RequestAborted)));

        v7.MapPost("/groups/{groupName}/files/{fileId}/write-lease", async (
            string groupName, string fileId, V7TransportService service, HttpContext ctx) =>
            await Run(ctx, () => service.AcquireWriteLeaseAsync(
                groupName, CurrentUsername(ctx), fileId, ctx.RequestAborted)));

        v7.MapPost("/groups/{groupName}/files/{fileId}/write-lease/renew", async (
            string groupName, string fileId, V7TransportService service, HttpContext ctx) =>
            await Run(ctx, () => service.RenewWriteLeaseAsync(
                groupName, CurrentUsername(ctx), fileId,
                ctx.Request.Headers[E2eeWriteLeaseService.HeaderName], ctx.RequestAborted)));

        v7.MapDelete("/groups/{groupName}/files/{fileId}/write-lease", async (
            string groupName, string fileId, V7TransportService service, HttpContext ctx) =>
            await Run(ctx, () => service.ReleaseWriteLeaseAsync(
                groupName, CurrentUsername(ctx), fileId,
                ctx.Request.Headers[E2eeWriteLeaseService.HeaderName], ctx.RequestAborted)));

        transfer.MapGet("/groups/{groupName}/files/{fileId}/chunk-hash/{chunkIndex}", async (
            string groupName, string fileId, int chunkIndex,
            V7TransportService service, HttpContext ctx) =>
            await Run(ctx, async () =>
            {
                var result = await service.GetChunkHashAsync(
                    groupName, CurrentUsername(ctx), fileId, chunkIndex, ctx.RequestAborted,
                    ctx.Request.Headers[E2eeWriteLeaseService.HeaderName], ReadContentGeneration(ctx));
                return new { hash = result.Hash, revision = result.Revision };
            }));

        v7.MapDelete("/groups/{groupName}/files/{fileId}/pending", async (
            string groupName, string fileId, V7TransportService service, HttpContext ctx) =>
            await Run(ctx, () => service.AbortUploadAsync(groupName, CurrentUsername(ctx), fileId,
                ctx.Request.Headers[E2eeWriteLeaseService.HeaderName], ctx.RequestAborted)));

        v7.MapDelete("/groups/{groupName}/files/{fileId}", async (
            string groupName, string fileId, long? expectedRevision, V7TransportService service, HttpContext ctx) =>
            await Run(ctx, async () =>
            {
                await service.DeleteFileAsync(
                    groupName, CurrentUsername(ctx), fileId,
                    ctx.Request.Headers[E2eeWriteLeaseService.HeaderName], ctx.RequestAborted, expectedRevision);
            }));

        v7.MapPatch("/groups/{groupName}/files/{fileId}/finalize", async (
            string groupName, string fileId, E2eeFinalizeFileRequest request,
            V7TransportService service, HttpContext ctx) =>
            await Run(ctx, async () =>
            {
                long generation = await service.FinalizeFileAsync(
                    groupName, CurrentUsername(ctx), fileId, request,
                    ctx.Request.Headers[E2eeWriteLeaseService.HeaderName], ctx.RequestAborted);
                if (request.OperationId is Guid saved && service.UsesSaveReceipts(groupName))
                    ctx.Response.Headers[CistaNAS.Shared.Crypto.E2eeTransferProtocol.CommittedSaveIdHeader] = saved.ToString("N");
                ctx.Response.Headers[CistaNAS.Shared.Crypto.E2eeTransferProtocol.ContentGenerationHeader] =
                    generation.ToString(System.Globalization.CultureInfo.InvariantCulture);
            }));

        transfer.MapPut("/groups/{groupName}/files/{fileId}/chunks/{chunkIndex}", async (
            string groupName, string fileId, int chunkIndex,
            V7TransportService service, HttpContext ctx) =>
        {
            var admission = ctx.RequestServices.GetRequiredService<V7TransferAdmission>();
            long bodyLength = ctx.Request.ContentLength ?? 0;
            using var slot = await admission.EnterAsync(CurrentUsername(ctx),
                V7TransferAdmission.EstimateUploadMemory(bodyLength), ctx.RequestAborted);
            if (slot is null) return Results.StatusCode(StatusCodes.Status429TooManyRequests);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ctx.RequestAborted);
            timeout.CancelAfter(admission.Timeout);
            try
            {
                if (ctx.Request.ContentLength is not long length)
                    return Results.StatusCode(StatusCodes.Status411LengthRequired);
                bool replace = ctx.Request.Query.TryGetValue("replace", out var value)
                    && bool.TryParse(value.FirstOrDefault(), out bool parsed)
                    && parsed;
                await service.UploadChunkAsync(
                    groupName, CurrentUsername(ctx), fileId, chunkIndex,
                    ctx.Request.Body, length, replace,
                    ctx.Request.Headers[E2eeWriteLeaseService.HeaderName], timeout.Token, ReadEpoch(ctx));
                return Results.NoContent();
            }
            catch (V7EpochChangedException) { return Results.Conflict(new { code = V7TransferProtocol.EpochChanged }); }
            catch (V7CryptoSuiteDisabledException ex) { return Results.Json(new { error = ex.Message }, statusCode: 503); }
            catch (E2eeWriteLeaseException ex) { return Results.Json(new { error = ex.Message }, statusCode: ex.StatusCode); }
            catch (UnauthorizedAccessException ex) { return Results.Json(new { error = ex.Message }, statusCode: 403); }
            catch (Exception ex) when (ex is ArgumentException or InvalidDataException
                or InvalidOperationException or CryptographicException or FileServiceException or VolumeException)
            { return Results.BadRequest(new { error = ex is CryptographicException ? "v7 暗号検証に失敗しました。" : ex.Message }); }
            catch (OperationCanceledException) when (timeout.IsCancellationRequested && !ctx.RequestAborted.IsCancellationRequested)
            {
                if (ctx.Response.HasStarted) { ctx.Abort(); return Results.Empty; }
                ctx.Response.Clear();
                return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            }
        });

        transfer.MapGet("/groups/{groupName}/files/{fileId}/chunks/{chunkIndex}", async (
            string groupName, string fileId, int chunkIndex,
            V7TransportService service, HttpContext ctx) =>
        {
            var admission = ctx.RequestServices.GetRequiredService<V7TransferAdmission>();
            using var slot = await admission.EnterAsync(CurrentUsername(ctx),
                V7TransferAdmission.MaxTransferMemoryBytes, ctx.RequestAborted);
            if (slot is null) return Results.StatusCode(StatusCodes.Status429TooManyRequests);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ctx.RequestAborted);
            timeout.CancelAfter(admission.Timeout);
            try
            {
                var result = await service.DownloadChunkAsync(
                    groupName, CurrentUsername(ctx), fileId, chunkIndex, timeout.Token, ReadEpoch(ctx),
                    ReadContentGeneration(ctx));
                ctx.Response.Headers["X-CistaNAS-V7-Group-Key-Epoch"] =
                    result.Context.GroupKeyEpoch.ToString(System.Globalization.CultureInfo.InvariantCulture);
                ctx.Response.Headers["X-CistaNAS-V7-Revision"] =
                    result.Context.Revision.ToString(System.Globalization.CultureInfo.InvariantCulture);
                ctx.Response.ContentType = "application/octet-stream";
                ctx.Response.ContentLength = result.Envelope.Length;
                ctx.Response.Headers.CacheControl = "no-store";
                await ctx.Response.Body.WriteAsync(result.Envelope, timeout.Token);
                return Results.Empty;
            }
            catch (V7EpochChangedException) { return Results.Conflict(new { code = V7TransferProtocol.EpochChanged }); }
            catch (E2eeReadIntegrityException ex)
            { return Results.Conflict(new { code = V7TransferProtocol.ReadIntegrityChanged, error = ex.Message }); }
            catch (V7CryptoSuiteDisabledException ex) { return Results.Json(new { error = ex.Message }, statusCode: 503); }
            catch (UnauthorizedAccessException ex) { return Results.Json(new { error = ex.Message }, statusCode: 403); }
            catch (FileNotFoundException ex) { return Results.NotFound(new { error = ex.Message }); }
            catch (Exception ex) when (ex is ArgumentException or InvalidDataException
                or InvalidOperationException or CryptographicException or FileServiceException or VolumeException)
            { return Results.BadRequest(new { error = ex is CryptographicException ? "v7 暗号検証に失敗しました。" : ex.Message }); }
            catch (OperationCanceledException) when (timeout.IsCancellationRequested && !ctx.RequestAborted.IsCancellationRequested)
            {
                if (ctx.Response.HasStarted) { ctx.Abort(); return Results.Empty; }
                ctx.Response.Clear();
                return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            }
        });

        return v7;
    }

    private static int? ReadEpoch(HttpContext context)
    {
        if (!context.Request.Headers.TryGetValue(V7TransferProtocol.EpochHeader, out var header)) return null;
        if (int.TryParse(header, out int epoch) && epoch > 0) return epoch;
        throw new ArgumentException("通信鍵の世代が不正です。");
    }

    private static long? ReadContentGeneration(HttpContext context)
    {
        if (!context.Request.Headers.TryGetValue(V7TransferProtocol.ContentGenerationHeader, out var header))
            return null;
        if (long.TryParse(header, System.Globalization.NumberStyles.None,
            System.Globalization.CultureInfo.InvariantCulture, out long generation) && generation >= 0)
            return generation;
        throw new ArgumentException("ファイル内容世代が不正です。");
    }

    private static string CurrentUsername(HttpContext ctx)
        => ctx.User.Identity?.Name ?? throw new UnauthorizedAccessException();

    private static async Task<IResult> Run<T>(HttpContext ctx, Func<Task<T>> action)
    {
        try
        {
            ctx.Response.Headers.CacheControl = "no-store";
            return Results.Ok(await action());
        }
        catch (V7CryptoSuiteDisabledException ex) { return Results.Json(new { error = ex.Message }, statusCode: 503); }
        catch (E2eeWriteLeaseException ex) { return Results.Json(new { error = ex.Message }, statusCode: ex.StatusCode); }
        catch (E2eeReadIntegrityException ex)
        { return Results.Conflict(new { code = V7TransferProtocol.ReadIntegrityChanged, error = ex.Message }); }
        catch (CistaNAS.Shared.Crypto.E2eeSaveAuthorityChangedException ex)
        { return Results.Conflict(new { code = CistaNAS.Shared.Crypto.E2eeTransferProtocol.SaveAuthorityChanged, error = ex.Message }); }
        catch (E2eeCatalogConflictException ex) { return Results.Conflict(new { error = ex.Message }); }
        catch (UnauthorizedAccessException ex) { return Results.Json(new { error = ex.Message }, statusCode: 403); }
        catch (FileNotFoundException ex) { return Results.NotFound(new { error = ex.Message }); }
        catch (Exception ex) when (ex is ArgumentException or InvalidDataException
            or InvalidOperationException or CryptographicException or FileServiceException or VolumeException)
        { return Results.BadRequest(new { error = ex is CryptographicException ? "v7 暗号検証に失敗しました。" : ex.Message }); }
    }

    private static async Task<IResult> Run(HttpContext ctx, Func<Task> action)
    {
        try
        {
            await action();
            return Results.NoContent();
        }
        catch (V7CryptoSuiteDisabledException ex) { return Results.Json(new { error = ex.Message }, statusCode: 503); }
        catch (E2eeWriteLeaseException ex) { return Results.Json(new { error = ex.Message }, statusCode: ex.StatusCode); }
        catch (E2eeReadIntegrityException ex)
        { return Results.Conflict(new { code = V7TransferProtocol.ReadIntegrityChanged, error = ex.Message }); }
        catch (CistaNAS.Shared.Crypto.E2eeSaveAuthorityChangedException ex)
        { return Results.Conflict(new { code = CistaNAS.Shared.Crypto.E2eeTransferProtocol.SaveAuthorityChanged, error = ex.Message }); }
        catch (E2eeCatalogConflictException ex) { return Results.Conflict(new { error = ex.Message }); }
        catch (UnauthorizedAccessException ex) { return Results.Json(new { error = ex.Message }, statusCode: 403); }
        catch (FileNotFoundException ex) { return Results.NotFound(new { error = ex.Message }); }
        catch (Exception ex) when (ex is ArgumentException or InvalidDataException
            or InvalidOperationException or CryptographicException or FileServiceException or VolumeException)
        { return Results.BadRequest(new { error = ex is CryptographicException ? "v7 暗号検証に失敗しました。" : ex.Message }); }
    }
}
