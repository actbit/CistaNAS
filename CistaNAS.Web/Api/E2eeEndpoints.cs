using CistaNAS.Shared.Crypto;
using CistaNAS.Web.Authorization;
using CistaNAS.Web.Models;
using CistaNAS.Web.Services;
using CistaNAS.Web.Storage;
using CistaNAS.Web.Volume;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace CistaNAS.Web.Api;

/// <summary>E2EE ボリューム向け API エンドポイント（/api/v1/e2ee）。</summary>
public static class E2eeEndpoints
{
    public static IEndpointRouteBuilder MapE2eeApi(this IEndpointRouteBuilder group)
    {
        var e2ee = group.MapGroup("/e2ee").RequireAuthorization().RequireRateLimiting("api");

        // ---- ボリューム操作（VolumeAccess ポリシー） ----
        e2ee.MapPost("/create-volume", CreateVolume);
        e2ee.MapPost("/{volumeName}/mount", Mount)
            .RequireAuthorization(CistaAuthorities.VolumeAccess);
        e2ee.MapGet("/{volumeName}/wrapped-key/{username}", GetWrappedKey)
            .RequireAuthorization(CistaAuthorities.VolumeAccess);
        e2ee.MapPost("/{volumeName}/create-file", CreateFile)
            .RequireAuthorization(CistaAuthorities.VolumeAccess);
        e2ee.MapPost("/{volumeName}/files/{fileId}/write-lease", AcquireWriteLease)
            .RequireAuthorization(CistaAuthorities.VolumeAccess);
        e2ee.MapPost("/{volumeName}/files/{fileId}/write-lease/renew", RenewWriteLease)
            .RequireAuthorization(CistaAuthorities.VolumeAccess);
        e2ee.MapDelete("/{volumeName}/files/{fileId}/write-lease", ReleaseWriteLease)
            .RequireAuthorization(CistaAuthorities.VolumeAccess);
        e2ee.MapPost("/{volumeName}/upload-chunk/{fileId}/{chunkIndex}", UploadChunk)
            .RequireAuthorization(CistaAuthorities.VolumeAccess);
        e2ee.MapGet("/{volumeName}/download-chunk/{fileId}/{chunkIndex}", DownloadChunk)
            .RequireAuthorization(CistaAuthorities.VolumeAccess)
            .RequireRateLimiting("file-read");
        e2ee.MapGet("/{volumeName}/group-key-info", GetGroupKeyInfo)
            .RequireAuthorization(CistaAuthorities.VolumeAccess);
        e2ee.MapPost("/{volumeName}/rewrap-file-keys", RewrapFileKeys)
            .RequireAuthorization(CistaAuthorities.VolumeAccess);
        e2ee.MapGet("/{volumeName}/chunk-hash/{fileId}/{chunkIndex}", GetChunkHash)
            .RequireAuthorization(CistaAuthorities.VolumeAccess)
            .RequireRateLimiting("file-read");
        e2ee.MapPatch("/{volumeName}/finalize-file/{fileId}", FinalizeFile)
            .RequireAuthorization(CistaAuthorities.VolumeAccess);
        e2ee.MapDelete("/{volumeName}/files/{fileId}", DeleteFile)
            .RequireAuthorization(CistaAuthorities.VolumeAccess);
        e2ee.MapGet("/{volumeName}/files", ListFiles)
            .RequireAuthorization(CistaAuthorities.VolumeAccess);
        e2ee.MapGet("/{volumeName}/entries", ListEntries)
            .RequireAuthorization(CistaAuthorities.VolumeAccess);
        e2ee.MapPost("/{volumeName}/directories", CreateDirectory)
            .RequireAuthorization(CistaAuthorities.VolumeAccess);
        e2ee.MapDelete("/{volumeName}/directories/{directoryId}", DeleteDirectory)
            .RequireAuthorization(CistaAuthorities.VolumeAccess);
        e2ee.MapPost("/{volumeName}/replace/{targetId}", ReplaceFile)
            .RequireAuthorization(CistaAuthorities.VolumeAccess);
        e2ee.MapPost("/{volumeName}/move", MoveEntry)
            .RequireAuthorization(CistaAuthorities.VolumeAccess);
        e2ee.MapGet("/{volumeName}/integrity", VerifyIntegrity)
            .RequireAuthorization(CistaAuthorities.VolumeOwner);
        e2ee.MapPost("/{volumeName}/repair/{fileId}", RepairFile)
            .RequireAuthorization(CistaAuthorities.VolumeOwner);
        e2ee.MapPost("/{volumeName}/gc", CollectOrphanChunks)
            .RequireAuthorization(CistaAuthorities.VolumeOwner);
        e2ee.MapPost("/{volumeName}/gc/expired-uploads", ReclaimExpiredOwnerUploads)
            .RequireAuthorization(CistaAuthorities.VolumeOwner);

        e2ee.MapGet("/{volumeName}/stats", GetStats)
            .RequireAuthorization(CistaAuthorities.VolumeAccess);

        // ---- オーナー限定操作（VolumeOwner ポリシー） ----
        e2ee.MapPost("/{volumeName}/add-wrapped-key", AddWrappedKey)
            .RequireAuthorization(CistaAuthorities.VolumeOwner);
        e2ee.MapGet("/{volumeName}/group-members", GetGroupMembers)
            .RequireAuthorization(CistaAuthorities.VolumeOwner);
        e2ee.MapPost("/{volumeName}/add-wrapped-keys-batch", AddWrappedKeysBatch)
            .RequireAuthorization(CistaAuthorities.VolumeOwner);
        e2ee.MapPut("/{volumeName}/quota/{username}", SetQuota)
            .RequireAuthorization(CistaAuthorities.VolumeOwner);

        // ---- 共有 v2: GroupKey epoch（オーナー限定の rotation） ----
        e2ee.MapPost("/{volumeName}/rotate-group-key", RotateGroupKey)
            .RequireAuthorization(CistaAuthorities.VolumeOwner);
        e2ee.MapGet("/{volumeName}/member-public-keys", GetMemberPublicKeys)
            .RequireAuthorization(CistaAuthorities.VolumeOwner);

        // ---- ECDH public key management ----
        e2ee.MapGet("/public-key/{username}", GetPublicKey);
        e2ee.MapPut("/my-public-key", SetMyPublicKey);
        // 決定論的 ECDH identity のセットアップ情報（identity salt は非秘密でサーバー管理）。
        // 秘密鍵はクライアント側で E2EE パスワードから導出され、サーバーには公開鍵のみ送られる。
        e2ee.MapGet("/identity-setup", GetIdentitySetup);

        // ---- Group E2EE volume ----
        // v7 は管理面を含めて /api/v7 に分離する。旧作成エンドポイントを
        // 残すと、v1 経由で v7 ボリュームを作れるため境界が曖昧になる。
        e2ee.MapPost("/create-group-volume", () => Results.Json(
            new { error = "グループE2EEボリュームの作成は /api/v7/groups/{groupName}/volume を使用してください。" },
            statusCode: StatusCodes.Status410Gone));

        // ---- Invitation ----
        e2ee.MapPost("/invitations", CreateInvitation);
        e2ee.MapGet("/invitations/{invitationId}", GetInvitation);
        e2ee.MapPost("/invitations/{invitationId}/accept", AcceptInvitation);

        return e2ee;
    }

    private static async Task<IResult> CreateVolume(E2eeCreateVolumeRequest req, VolumeService volumeService, HttpContext ctx)
    {
        string username = ctx.User.Identity?.Name ?? "";
        if (string.IsNullOrEmpty(username))
            return Results.Unauthorized();

        try
        {
            var info = await volumeService.CreateE2eeAsync(req.VolumeName, username, req.WrappedMasterKey, req.ChunkSize);
            return Results.Created($"/api/v1/e2ee/{req.VolumeName}/mount", info);
        }
        catch (VolumeException ex)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
    }

    private static async Task<IResult> Mount(string volumeName, VolumeService volumeService, HttpContext ctx)
    {
        string username = ctx.User.Identity?.Name ?? "";
        if (string.IsNullOrEmpty(username))
            return Results.Unauthorized();

        try
        {
            var info = await volumeService.MountE2eeAsync(volumeName, username);
            return Results.Ok(info);
        }
        catch (VolumeException ex)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
    }

    private static async Task<IResult> GetWrappedKey(string volumeName, string username, VolumeService vs, HttpContext ctx)
    {
        string caller = ctx.User.Identity?.Name ?? "";
        if (string.IsNullOrEmpty(caller))
            return Results.Unauthorized();

        if (caller != username)
            return Results.Forbid();

        // defense-in-depth: ポリシーで VolumeAccess をチェック済みだが
        // アクセス権取消後にラップ鍵が残存するケースを防ぐため再チェック
        if (!await vs.HasAccessAsync(volumeName, caller))
            return Results.Forbid();

        if (!vs.IsMounted(volumeName))
            return Results.NotFound(new { error = "ボリュームがマウントされていません。" });

        try
        {
            var res = await vs.GetWrappedKeyAsync(volumeName, username);
            return res is not null
                ? Results.Ok(res)
                : Results.NotFound(new { error = "このユーザーの wrapped key が見つかりません。" });
        }
        catch (VolumeException ex)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
    }

    // ---- 共有 v2: GroupKey epoch ----

    private static async Task<IResult> GetGroupKeyInfo(string volumeName, VolumeService vs, HttpContext ctx)
    {
        string username = ctx.User.Identity?.Name ?? "";
        if (string.IsNullOrEmpty(username))
            return Results.Unauthorized();
        if (!await vs.HasAccessAsync(volumeName, username))
            return Results.Forbid();

        try
        {
            var info = await vs.GetGroupKeyInfoAsync(volumeName, username, ctx.RequestAborted);
            return info is not null ? Results.Ok(info) : Results.NotFound();
        }
        catch (VolumeException ex)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
    }

    private static async Task<IResult> RotateGroupKey(string volumeName, E2eeRotateGroupKeyRequest req,
        VolumeService vs, HttpContext ctx)
    {
        string username = ctx.User.Identity?.Name ?? "";
        if (string.IsNullOrEmpty(username))
            return Results.Unauthorized();

        try
        {
            // wrap 対象は検証済み remaining members のみ。SharingEnabled=false の member 宛ても
            // アクセス継続のため wrap を登録する（revoke は共有ポリシーで拒否しない）
            var skipped = await vs.RotateGroupKeyAsync(volumeName, username, req);
            return Results.Ok(new { keyEpoch = req.NewEpoch, skippedUsers = skipped });
        }
        catch (VolumeException ex)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
    }

    private static async Task<IResult> GetMemberPublicKeys(string volumeName, VolumeService vs, HttpContext ctx)
    {
        string username = ctx.User.Identity?.Name ?? "";
        if (string.IsNullOrEmpty(username))
            return Results.Unauthorized();

        try
        {
            var members = await vs.GetMemberPublicKeysAsync(volumeName, username, ctx.RequestAborted);
            return Results.Ok(members);
        }
        catch (VolumeException ex)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
    }

    private static async Task<IResult> RewrapFileKeys(string volumeName, E2eeRewrapFileKeysRequest req,
        VolumeService vs, E2eeFileService e2eeFs, HttpContext ctx)
    {
        string username = ctx.User.Identity?.Name ?? "";
        if (string.IsNullOrEmpty(username))
            return Results.Unauthorized();
        if (!await vs.HasAccessAsync(volumeName, username))
            return Results.Forbid();
        if (!vs.IsMounted(volumeName))
            return Results.NotFound(new { error = "ボリュームがマウントされていません。" });

        try
        {
            await e2eeFs.RewrapFileKeysAsync(volumeName, req, username, ctx.RequestAborted);
            return Results.Ok(new { rewrapped = req.Rewraps.Count });
        }
        catch (FileServiceException ex)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
    }

    private static async Task<IResult> CreateFile(string volumeName, E2eeCreateFileRequest req, HttpContext ctx,
        VolumeService vs, E2eeFileService e2eeFs, E2eeWriteLeaseService leases)
    {
        string username = ctx.User.Identity?.Name ?? "";
        // v2 では WrappedFileKey の AAD に fileId が bind されるため、クライアント生成 fileId を優先
        // （CreateFileAsync 側で GUID 形式・重複を検証済み。汚染はリース確保前の BadRequest で排除）。
        string fileId = string.IsNullOrWhiteSpace(req.FileId) ? Guid.NewGuid().ToString("N") : req.FileId;
        WriteLease? lease = null;
        try
        {
            // fileIdを公開する前にリースを確保し、作成→取得の競合窓をなくす。
            lease = await leases.AcquireAsync(volumeName, fileId, ctx.RequestAborted);
            var entry = await e2eeFs.CreateFileAsync(volumeName, req, username,
                ctx.RequestAborted, fileId);
            entry.WriteLeaseToken = lease.Token;
            if (e2eeFs.UsesPersonalApiSaveReceipts(volumeName))
            {
                ctx.Response.Headers[E2eeTransferProtocol.SaveReceiptVersionHeader] = "1";
                if (e2eeFs.SaveAuthorityEpoch(volumeName) is Guid epoch)
                    ctx.Response.Headers[E2eeTransferProtocol.SaveAuthorityEpochHeader] = epoch.ToString("N");
            }
            return Results.Created($"/api/v1/e2ee/{volumeName}/upload-chunk/{entry.FileId}/0", entry);
        }
        catch (FileServiceException ex)
        {
            if (lease is not null)
            {
                try { await leases.ReleaseAsync(volumeName, fileId, lease.Token, CancellationToken.None); }
                catch { }
            }
            return Results.BadRequest(new { error = ex.Message });
        }
        catch
        {
            if (lease is not null)
            {
                try { await leases.ReleaseAsync(volumeName, fileId, lease.Token, CancellationToken.None); }
                catch { }
            }
            throw;
        }
    }

    private static async Task<IResult> UploadChunk(string volumeName, string fileId, int chunkIndex,
        HttpRequest request, VolumeService vs, E2eeFileService e2eeFs, E2eeWriteLeaseService leases, bool replace = false)
    {
        if (request.ContentLength is not long len || len < 0)
            return Results.StatusCode(StatusCodes.Status411LengthRequired);
        var epochHeader = request.Headers["X-Chunk-KeyEpoch"];
        int epoch = 0; // Existing v1 clients may omit the header.
        if (epochHeader.Count > 0 && (epochHeader.Count != 1
            || !int.TryParse(epochHeader[0], System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture, out epoch)))
            return Results.BadRequest(new { error = "X-Chunk-KeyEpoch が不正です。" });
        try
        {
            await leases.RunWithLeaseAsync(volumeName, fileId,
                request.Headers[E2eeWriteLeaseService.HeaderName],
                ct => e2eeFs.UploadChunkAsync(volumeName, fileId, chunkIndex, request.Body, len, replace, ct, epoch, request.Headers[E2eeWriteLeaseService.HeaderName]),
                request.HttpContext.RequestAborted);
            return Results.Ok();
        }
        catch (FileServiceException ex)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
        catch (E2eeWriteLeaseException ex)
        {
            return Results.Json(new { error = ex.Message }, statusCode: ex.StatusCode);
        }
    }

    private static async Task<IResult> DownloadChunk(string volumeName, string fileId, int chunkIndex, HttpContext ctx, VolumeService vs, E2eeFileService e2eeFs)
    {
        try
        {
            var (stream, length, revision, keyEpoch) = await e2eeFs.DownloadChunkAsync(
                volumeName, fileId, chunkIndex, ctx.RequestAborted, ReadContentGeneration(ctx));
            ctx.Response.Headers["X-Chunk-Revision"] = revision.ToString();
            // crypto format v2: このチャンクが暗号化されたときの keyEpoch（v1 では 0）。
            // v2 チャンクの nonce / AAD は keyEpoch を bind するため復号に必須。
            ctx.Response.Headers["X-Chunk-KeyEpoch"] = keyEpoch.ToString();
            return Results.Stream(stream, "application/octet-stream", null, null, enableRangeProcessing: false);
        }
        catch (FileServiceException ex)
        {
            return Results.NotFound(new { error = ex.Message });
        }
        catch (VolumeException ex)
        {
            return Results.Json(new { error = ex.Message }, statusCode: StatusCodes.Status423Locked);
        }
        catch (E2eeReadIntegrityException ex)
        {
            return Results.Conflict(new { code = E2eeTransferProtocol.ReadIntegrityChanged, error = ex.Message });
        }
        catch (ArgumentException ex)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
    }

    private static async Task<IResult> GetChunkHash(string volumeName, string fileId, int chunkIndex, HttpContext ctx, E2eeFileService e2eeFs)
    {
        try
        {
            string? token = ctx.Request.Headers[E2eeWriteLeaseService.HeaderName];
            var (hash, revision) = await e2eeFs.GetChunkHashAsync(
                volumeName, fileId, chunkIndex, ctx.RequestAborted, token,
                string.IsNullOrEmpty(token), ReadContentGeneration(ctx));
            return hash is not null
                ? Results.Ok(new { hash, revision })
                : Results.NotFound(new { error = "チャンクハッシュが見つかりません。" });
        }
        catch (VolumeException ex)
        {
            return Results.Json(new { error = ex.Message }, statusCode: StatusCodes.Status423Locked);
        }
        catch (E2eeReadIntegrityException ex)
        {
            return Results.Conflict(new { code = E2eeTransferProtocol.ReadIntegrityChanged, error = ex.Message });
        }
        catch (ArgumentException ex)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
    }

    private static long? ReadContentGeneration(HttpContext context)
    {
        if (!context.Request.Headers.TryGetValue(E2eeTransferProtocol.ContentGenerationHeader, out var header))
            return null;
        if (long.TryParse(header, System.Globalization.NumberStyles.None,
            System.Globalization.CultureInfo.InvariantCulture, out long generation) && generation >= 0)
            return generation;
        throw new ArgumentException("ファイル内容の世代が不正です。");
    }

    private static async Task<IResult> FinalizeFile(string volumeName, string fileId, E2eeFinalizeFileRequest req, HttpContext ctx, VolumeService vs, E2eeFileService e2eeFs, E2eeWriteLeaseService leases)
    {
        try
        {
            if (req.OperationId.HasValue && !e2eeFs.UsesPersonalApiSaveReceipts(volumeName))
                return Results.Conflict(new { error = "E2EE save receipts are not available for this volume." });
            await leases.RunWithLeaseAsync(volumeName, fileId,
                ctx.Request.Headers[E2eeWriteLeaseService.HeaderName],
                async ct =>
                {
                    long generation = await e2eeFs.FinalizeFileAsync(volumeName, fileId, req, ct,
                        ctx.Request.Headers[E2eeWriteLeaseService.HeaderName], ctx.User.Identity?.Name);
                    if (req.OperationId is Guid saved && e2eeFs.UsesPersonalApiSaveReceipts(volumeName))
                        ctx.Response.Headers[E2eeTransferProtocol.CommittedSaveIdHeader] = saved.ToString("N");
                    ctx.Response.Headers[E2eeTransferProtocol.ContentGenerationHeader] =
                        generation.ToString(System.Globalization.CultureInfo.InvariantCulture);
                }, ctx.RequestAborted);
            return Results.Ok();
        }
        catch (CistaNAS.Shared.Crypto.E2eeSaveAuthorityChangedException ex)
        { return Results.Conflict(new { code = CistaNAS.Shared.Crypto.E2eeTransferProtocol.SaveAuthorityChanged, error = ex.Message }); }
        catch (E2eeCatalogConflictException ex) { return Results.Conflict(new { error = ex.Message }); }
        catch (FileServiceException ex)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
        catch (E2eeWriteLeaseException ex)
        {
            return Results.Json(new { error = ex.Message }, statusCode: ex.StatusCode);
        }
    }

    private static async Task<IResult> DeleteFile(string volumeName, string fileId, HttpContext ctx, VolumeService vs, E2eeFileService e2eeFs, E2eeWriteLeaseService leases, long? expectedRevision = null)
    {
        try
        {
            await leases.RunWithLeaseAsync(volumeName, fileId,
                ctx.Request.Headers[E2eeWriteLeaseService.HeaderName],
                ct => e2eeFs.DeleteFileAsync(volumeName, fileId, ct, expectedRevision), ctx.RequestAborted);
            return Results.NoContent();
        }
        catch (E2eeCatalogConflictException ex) { return Results.Conflict(new { error = ex.Message }); }
        catch (FileServiceException ex)
        {
            return Results.NotFound(new { error = ex.Message });
        }
        catch (E2eeWriteLeaseException ex)
        {
            return Results.Json(new { error = ex.Message }, statusCode: ex.StatusCode);
        }
    }

    private static async Task<IResult> AcquireWriteLease(string volumeName, string fileId, HttpContext ctx,
        E2eeFileService e2eeFs, E2eeWriteLeaseService leases)
    {
        WriteLease? lease = null;
        try
        {
            lease = await leases.AcquireAsync(volumeName, fileId, ctx.RequestAborted);
            if (!await e2eeFs.ExistsAsync(volumeName, fileId, ctx.RequestAborted))
            {
                await leases.ReleaseAsync(volumeName, fileId, lease.Token, CancellationToken.None);
                return Results.NotFound(new { error = "ファイルが見つかりません。" });
            }
            return Results.Ok(lease);
        }
        catch (FileServiceException ex)
        {
            if (lease is not null)
            {
                try { await leases.ReleaseAsync(volumeName, fileId, lease.Token, CancellationToken.None); }
                catch { }
            }
            return Results.BadRequest(new { error = ex.Message });
        }
        catch (E2eeWriteLeaseException ex)
        {
            return Results.Json(new { error = ex.Message }, statusCode: ex.StatusCode);
        }
        catch
        {
            if (lease is not null)
            {
                try { await leases.ReleaseAsync(volumeName, fileId, lease.Token, CancellationToken.None); }
                catch { }
            }
            throw;
        }
    }

    private static async Task<IResult> RenewWriteLease(string volumeName, string fileId, HttpContext ctx, E2eeWriteLeaseService leases)
    {
        try
        {
            await leases.ValidateAndRenewAsync(volumeName, fileId, ctx.Request.Headers[E2eeWriteLeaseService.HeaderName], ctx.RequestAborted);
            return Results.NoContent();
        }
        catch (E2eeWriteLeaseException ex)
        {
            return Results.Json(new { error = ex.Message }, statusCode: ex.StatusCode);
        }
    }

    private static async Task<IResult> ReleaseWriteLease(string volumeName, string fileId, HttpContext ctx, E2eeWriteLeaseService leases)
    {
        try
        {
            await leases.ReleaseAsync(volumeName, fileId, ctx.Request.Headers[E2eeWriteLeaseService.HeaderName], ctx.RequestAborted);
            return Results.NoContent();
        }
        catch (E2eeWriteLeaseException ex)
        {
            return Results.Json(new { error = ex.Message }, statusCode: ex.StatusCode);
        }
    }

    private static async Task<IResult> ListFiles(string volumeName, HttpContext ctx, VolumeService vs, E2eeFileService e2eeFs)
    {
        try
        {
            if (e2eeFs.UsesPersonalApiSaveReceipts(volumeName))
            {
                ctx.Response.Headers[E2eeTransferProtocol.SaveReceiptVersionHeader] = "1";
                if (e2eeFs.SaveAuthorityEpoch(volumeName) is Guid epoch)
                    ctx.Response.Headers[E2eeTransferProtocol.SaveAuthorityEpochHeader] = epoch.ToString("N");
            }
            return Results.Ok(await e2eeFs.ListFilesAsync(volumeName, ctx.RequestAborted));
        }
        catch (VolumeException ex) when (ex.IsNotMounted)
        {
            return Results.Json(new { error = ex.Message }, statusCode: StatusCodes.Status423Locked);
        }
        catch (FileServiceException ex)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
    }

    private static async Task<IResult> ListEntries(string volumeName, HttpContext ctx, E2eeFileService e2eeFs)
    {
        try
        {
            if (e2eeFs.UsesPersonalApiSaveReceipts(volumeName))
            {
                ctx.Response.Headers[E2eeTransferProtocol.SaveReceiptVersionHeader] = "1";
                if (e2eeFs.SaveAuthorityEpoch(volumeName) is Guid epoch)
                    ctx.Response.Headers[E2eeTransferProtocol.SaveAuthorityEpochHeader] = epoch.ToString("N");
            }
            return Results.Ok(await e2eeFs.ListEntriesAsync(volumeName, ctx.RequestAborted));
        }
        catch (VolumeException ex) when (ex.IsNotMounted)
        {
            return Results.Json(new { error = ex.Message }, statusCode: StatusCodes.Status423Locked);
        }
        catch (FileServiceException ex)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
    }

    private static async Task<IResult> CreateDirectory(
        string volumeName, E2eeCreateDirectoryRequest req, HttpContext ctx,
        E2eeFileService e2eeFs)
    {
        string username = ctx.User.Identity?.Name ?? "";
        if (string.IsNullOrEmpty(username)) return Results.Unauthorized();
        try
        {
            var entry = await e2eeFs.CreateDirectoryAsync(volumeName, req, username, ctx.RequestAborted);
            return Results.Created($"/api/v1/e2ee/{Uri.EscapeDataString(volumeName)}/entries", entry);
        }
        catch (E2eeCatalogConflictException ex)
        {
            return Results.Conflict(new { error = ex.Message });
        }
        catch (FileServiceException ex)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
    }

    private static async Task<IResult> DeleteDirectory(
        string volumeName, string directoryId, long? expectedRevision,
        HttpContext ctx, E2eeFileService e2eeFs)
    {
        try
        {
            await e2eeFs.DeleteDirectoryAsync(volumeName, directoryId, expectedRevision ?? 0, ctx.RequestAborted);
            return Results.NoContent();
        }
        catch (E2eeCatalogConflictException ex)
        {
            return Results.Conflict(new { error = ex.Message });
        }
        catch (FileServiceException ex)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
    }

    private static async Task<IResult> ReplaceFile(string volumeName, string targetId,
        E2eeMoveEntryRequest req, HttpContext ctx, E2eeFileService files, E2eeWriteLeaseService leases)
    {
        try
        {
            await files.ReplaceFileAsync(volumeName, req, targetId, leases, ctx.RequestAborted);
            return Results.NoContent();
        }
        catch (E2eeWriteLeaseException ex) { return Results.Json(new { error = ex.Message }, statusCode: ex.StatusCode); }
        catch (E2eeCatalogConflictException ex) { return Results.Conflict(new { error = ex.Message }); }
        catch (FileServiceException ex) { return Results.BadRequest(new { error = ex.Message }); }
    }

    private static async Task<IResult> MoveEntry(
        string volumeName, E2eeMoveEntryRequest req, HttpContext ctx, E2eeFileService e2eeFs)
    {
        try
        {
            await e2eeFs.MoveEntryAsync(volumeName, req, ctx.RequestAborted);
            return Results.NoContent();
        }
        catch (E2eeCatalogConflictException ex)
        {
            return Results.Conflict(new { error = ex.Message });
        }
        catch (FileServiceException ex)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
    }

    private static async Task<IResult> VerifyIntegrity(string volumeName, HttpContext ctx, E2eeFileService e2eeFs)
    {
        try
        {
            return Results.Ok(await e2eeFs.VerifyIntegrityAsync(volumeName, ct: ctx.RequestAborted));
        }
        catch (FileServiceException ex) { return Results.BadRequest(new { error = ex.Message }); }
    }

    private static async Task<IResult> RepairFile(string volumeName, string fileId, HttpContext ctx, E2eeFileService e2eeFs)
    {
        try
        {
            return Results.Ok(await e2eeFs.RepairAsync(volumeName, fileId, ctx.RequestAborted));
        }
        catch (FileServiceException ex) { return Results.BadRequest(new { error = ex.Message }); }
    }

    private static async Task<IResult> ReclaimExpiredOwnerUploads(
        string volumeName, string? afterFileId, HttpContext ctx, E2eeFileService files)
    {
        string requester = ctx.User.Identity?.Name ?? "";
        if (string.IsNullOrEmpty(requester)) return Results.Unauthorized();
        try
        {
            var (examinedCount, removedCount, nextAfterFileId) = await files.ReclaimExpiredOwnerUploadsAsync(
                volumeName, requester, afterFileId, ctx.RequestAborted);
            return Results.Ok(new { examinedCount, removedCount, nextAfterFileId });
        }
        catch (FileServiceException ex) { return Results.BadRequest(new { error = ex.Message }); }
        catch (VolumeException ex) { return Results.BadRequest(new { error = ex.Message }); }
    }

    private static async Task<IResult> CollectOrphanChunks(
        string volumeName, bool? dryRun, HttpContext ctx, ChunkGarbageCollector gc)
    {
        try
        {
            return Results.Ok(await gc.CollectAsync(volumeName, dryRun ?? true, ctx.RequestAborted));
        }
        catch (FileServiceException ex) { return Results.BadRequest(new { error = ex.Message }); }
        catch (VolumeException ex) { return Results.BadRequest(new { error = ex.Message }); }
    }

    private static async Task<IResult> AddWrappedKey(string volumeName, E2eeAddWrappedKeyRequest req,
        VolumeService volumeService, ISharingPolicy sharingPolicy, HttpContext ctx)
    {
        string granter = ctx.User.Identity?.Name ?? "";
        if (string.IsNullOrEmpty(granter)) return Results.Unauthorized();

        // 認可ポリシー VolumeOwner は granter がボリュームオーナーであることを保証する。
        // サービス層 (VolumeService.AddE2eeWrappedKeyAsync) で granter == OwnerUser を再確認しているため、
        // ここでは granter と req.Username が一致する必要はない (共有フロー: オーナーが他人宛にラップ鍵を追加する)。

        // 共有ポリシー: sender（オーナー）と recipient の双方が共有可能であること（server-side enforcement）
        if (!await sharingPolicy.IsAllowedAsync(SharingAction.Send, granter))
            return Results.Json(new { error = "Sharing is disabled for this account." }, statusCode: 403);
        if (!await sharingPolicy.IsAllowedAsync(SharingAction.Receive, req.Username))
            return Results.Json(new { error = "The target user does not accept shares." }, statusCode: 409);

        try
        {
            await volumeService.AddE2eeWrappedKeyAsync(volumeName, granter, req.Username, req.WrappedMasterKey, req.ExpectedKeyEpoch);
            return Results.Ok();
        }
        catch (E2eeCatalogConflictException ex) { return Results.Conflict(new { error = ex.Message }); }
        catch (VolumeException ex)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
    }

    // ---- ECDH public key ----

    private static async Task<IResult> GetPublicKey(string username, HttpContext ctx, AccountService accountService)
    {
        string caller = ctx.User.Identity?.Name ?? "";
        if (string.IsNullOrEmpty(caller)) return Results.Unauthorized();

        // 公開鍵は暗号プロトコル上公開を前提とするため、認証済みユーザー間で相互参照を許可。
        // ECDH 鍵共有ワークフローで他ユーザーの公開鍵を取得する必要がある。
        var pubKey = await accountService.GetPublicKeyInfoAsync(username);
        return pubKey is not null
            ? Results.Ok(new { publicKey = pubKey.Value.PublicKey, algorithm = pubKey.Value.Algorithm })
            : Results.NotFound(new { error = "公開鍵が登録されていません。" });
    }

    private static async Task<IResult> GetIdentitySetup(HttpContext ctx, AccountService accountService,
        ISharingPolicy sharingPolicy)
    {
        string username = ctx.User.Identity?.Name ?? "";
        if (string.IsNullOrEmpty(username)) return Results.Unauthorized();

        // ECDH identity（共有用）は共有機能の一部。無効ユーザーにはセットアップを要求しない。
        if (!await sharingPolicy.IsAllowedAsync(SharingAction.SetupEcdh, username))
            return Results.Json(new { error = "Sharing is disabled for this account." }, statusCode: 403);

        try
        {
            var info = await accountService.GetOrCreateEcdhIdentityAsync(username);
            return Results.Ok(new
            {
                identitySalt = Convert.ToBase64String(info.IdentitySalt),
                derivationVersion = info.DerivationVersion,
                publicKey = info.PublicKey,
                algorithm = info.PublicKey is null ? V7IdentityKey.Algorithm : MlKemIdentityKey.DetectAlgorithm(Convert.FromBase64String(info.PublicKey)),
                kdf = new
                {
                    algorithm = KdfSpec.DefaultArgon2id.Algorithm,
                    iterations = KdfSpec.DefaultArgon2id.Iterations,
                    memoryKiB = KdfSpec.DefaultArgon2id.MemoryKiB,
                    timeCost = KdfSpec.DefaultArgon2id.TimeCost,
                    parallelism = KdfSpec.DefaultArgon2id.Parallelism,
                },
            });
        }
        catch (InvalidOperationException ex)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
    }

    private static async Task<IResult> SetMyPublicKey(SetPublicKeyRequest req, HttpContext ctx,
        ISharingPolicy sharingPolicy, AccountService accountService, bool rotate = false)
    {
        string username = ctx.User.Identity?.Name ?? "";
        if (string.IsNullOrEmpty(username)) return Results.Unauthorized();

        // 公開鍵の登録 / 更新も共有ポリシーの対象（無効ユーザーに ECDH セットアップを要求しない）。
        // rotation（既存鍵の更新）自体はセキュリティ操作として許可し、identity の有効性は
        // クライアント側の unwrap 検証（既存公開鍵との一致確認）で担保する。
        if (!await sharingPolicy.IsAllowedAsync(SharingAction.SetupEcdh, username))
            return Results.Json(new { error = "Sharing is disabled for this account." }, statusCode: 403);

        try
        {
            await accountService.UpdatePublicKeyAsync(username, req.PublicKey, allowRotation: rotate);
            return Results.Ok();
        }
        catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
    }

    // ---- Group E2EE volume ----

    private static async Task<IResult> CreateGroupVolume(CreateGroupE2eeVolumeRequest req,
        VolumeService vs, ISharingPolicy sharingPolicy, HttpContext ctx)
    {
        string username = ctx.User.Identity?.Name ?? "";
        if (string.IsNullOrEmpty(username)) return Results.Unauthorized();

        // グループ E2EE ボリュームの作成は共有操作。無効ユーザーには作成を許可しない。
        if (!await sharingPolicy.IsAllowedAsync(SharingAction.Send, username))
            return Results.Json(new { error = "Sharing is disabled for this account." }, statusCode: 403);

        try
        {
            var info = await vs.CreateGroupE2eeAsync(req.GroupName, username, req.OwnerWrappedKey, req.ChunkSize);
            return Results.Created($"/api/v7/groups/{Uri.EscapeDataString(req.GroupName)}/mount", info);
        }
        catch (VolumeException ex) { return Results.BadRequest(new { error = ex.Message }); }
    }

    private static async Task<IResult> GetGroupMembers(string volumeName, VolumeService vs, HttpContext ctx)
    {
        string username = ctx.User.Identity?.Name ?? "";
        if (string.IsNullOrEmpty(username)) return Results.Unauthorized();
        try
        {
            var members = await vs.GetGroupMembersWithPublicKeysAsync(volumeName, username);
            var result = members.Select(m => new
            {
                m.Username,
                m.PublicKey,
                algorithm = m.PublicKey is null ? null : MlKemIdentityKey.DetectAlgorithm(Convert.FromBase64String(m.PublicKey)),
            });
            return Results.Ok(result);
        }
        catch (VolumeException ex) { return Results.BadRequest(new { error = ex.Message }); }
    }

    private static async Task<IResult> AddWrappedKeysBatch(string volumeName, AddE2eeWrappedKeysBatchRequest req,
        VolumeService vs, ISharingPolicy sharingPolicy, HttpContext ctx)
    {
        string username = ctx.User.Identity?.Name ?? "";
        if (string.IsNullOrEmpty(username)) return Results.Unauthorized();
        // sender（オーナー）も共有ポリシーの対象（単独 add-wrapped-key と同等の強制）
        if (!await sharingPolicy.IsAllowedAsync(SharingAction.Send, username))
            return Results.Json(new { error = "Sharing is disabled for this account." }, statusCode: 403);
        try
        {
            // SharingEnabled=false（または global 無効）の受取先は skip され、呼び出し元へ返される（silent skip はしない）
            var skipped = await vs.AddE2eeWrappedKeysBatchAsync(volumeName, username, req.WrappedKeys, req.ExpectedKeyEpoch);
            return Results.Ok(new { skippedUsers = skipped });
        }
        catch (E2eeCatalogConflictException ex) { return Results.Conflict(new { error = ex.Message }); }
        catch (VolumeException ex) { return Results.BadRequest(new { error = ex.Message }); }
    }

    // ---- Invitation ----

    private static async Task<IResult> CreateInvitation(CreateInvitationRequest req, HttpContext ctx,
        InvitationService invSvc, ISharingPolicy sharingPolicy)
    {
        string username = ctx.User.Identity?.Name ?? "";
        if (string.IsNullOrEmpty(username)) return Results.Unauthorized();

        // 招待は共有操作: sender（招待者）と recipient（被招待者）の双方が共有可能であること。
        if (!await sharingPolicy.IsAllowedAsync(SharingAction.Send, username))
            return Results.Json(new { error = "Sharing is disabled for this account." }, statusCode: 403);
        if (!await sharingPolicy.IsAllowedAsync(SharingAction.Receive, req.TargetUsername))
            return Results.Json(new { error = "The target user does not accept shares." }, statusCode: 409);

        var record = invSvc.Create(username, req.TargetUsername);
        return Results.Ok(new { record.InvitationId });
    }

    private static IResult GetInvitation(string invitationId, InvitationService invSvc, HttpContext ctx)
    {
        string caller = ctx.User.Identity?.Name ?? "";
        if (string.IsNullOrEmpty(caller))
            return Results.Unauthorized();

        var record = invSvc.Find(invitationId);
        if (record is null)
            return Results.NotFound(new { error = "招待が見つかりません。" });

        if (record.InviterUsername != caller && !string.Equals(record.TargetUsername, caller, StringComparison.Ordinal))
            return Results.Forbid();

        // 招待者には受諾済みデータ（暗号化された公開鍵）も返す
        return Results.Ok(new
        {
            record.InvitationId,
            record.InviterUsername,
            record.TargetUsername,
            record.CreatedAt,
            record.EncryptedPublicKey,
            record.Nonce,
            AcceptedAt = record.AcceptedAt,
        });
    }

    private static async Task<IResult> AcceptInvitation(string invitationId, AcceptInvitationRequest req,
        InvitationService invSvc, ISharingPolicy sharingPolicy, HttpContext ctx)
    {
        string caller = ctx.User.Identity?.Name ?? "";
        if (string.IsNullOrEmpty(caller))
            return Results.Unauthorized();

        var record = invSvc.Find(invitationId);
        if (record is null) return Results.NotFound(new { error = "招待が見つかりません。" });

        if (!string.Equals(record.TargetUsername, caller, StringComparison.Ordinal))
            return Results.Forbid();

        // 受信側も共有ポリシーの対象（無効化ユーザーは共有先になれない）。idempotent に拒否。
        if (!await sharingPolicy.IsAllowedAsync(SharingAction.Receive, caller))
            return Results.Json(new { error = "Sharing is disabled for this account." }, statusCode: 403);

        try
        {
            invSvc.SetAcceptedData(invitationId, req.EncryptedPublicKey, req.Nonce);
            // 招待者が暗号化済み公開鍵を取得できるよう、削除は BackgroundService の
            // クリーンアップに委ねる（MaxAge 到達時に自動削除）。
            return Results.Ok();
        }
        catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
    }

    // ---- クオータ ----

    private static async Task<IResult> GetStats(string volumeName, HttpContext ctx, VolumeService vs, E2eeFileService e2eeFs)
    {
        string username = ctx.User.Identity?.Name ?? "";
        if (string.IsNullOrEmpty(username)) return Results.Unauthorized();

        try
        {
            var stats = await e2eeFs.GetStatsAsync(volumeName, username, ctx.RequestAborted);
            return Results.Ok(stats);
        }
        catch (FileServiceException ex)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
    }

    private static async Task<IResult> SetQuota(string volumeName, string username, E2eeSetQuotaRequest req,
        VolumeService vs, HttpContext ctx)
    {
        string requester = ctx.User.Identity?.Name ?? "";
        if (string.IsNullOrEmpty(requester)) return Results.Unauthorized();
        try
        {
            await vs.SetUserQuotaAsync(volumeName, requester, username, req.MaxBytes);
            return Results.Ok(new { maxBytes = req.MaxBytes });
        }
        catch (VolumeException ex)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
    }
}
