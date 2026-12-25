using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Routing;
using CistaNAS.Shared;
using CistaNAS.Shared.Crypto;
using CistaNAS.Web.Authorization;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Models;
using CistaNAS.Web.Services;
using CistaNAS.Web.Storage;
using Microsoft.Extensions.DependencyInjection;
using StreamingTokenService = CistaNAS.Web.Services.StreamingTokenService;

namespace CistaNAS.Web.Api;

internal static class PathSanitizer
{
    // Kestrel already decodes the route value, except for encoded path
    // separators. Decode the original catch-all once, rather than decoding
    // a route value that has already lost the distinction between %25 and %.
    public static string SanitizeRouteFileName(HttpContext context, string routeValue)
    {
        string? target = context.Features.Get<IHttpRequestFeature>()?.RawTarget;
        if (string.IsNullOrEmpty(target) || context.GetEndpoint() is not RouteEndpoint endpoint)
            return SanitizeFileName(routeValue);

        int queryAt = target.IndexOf('?');
        ReadOnlySpan<char> path = queryAt < 0 ? target.AsSpan() : target.AsSpan(0, queryAt);
        if (path.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
            || path.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            int schemeAt = path.IndexOf("://");
            path = path[(schemeAt + 3)..];
            int slashAt = path.IndexOf('/');
            if (slashAt < 0) throw InvalidFilePath();
            path = path[slashAt..];
        }
        if (path.IsEmpty || path[0] != '/') throw InvalidFilePath();

        // Require the original path to agree with the route the server
        // actually selected. Kestrel leaves encoded forward slashes intact.
        // If middleware or normalization changed the path, do not act on a
        // different file from the one that was routed.
        string routingPath = Uri.UnescapeDataString(System.Text.RegularExpressions.Regex.Replace(
            path.ToString(), "%2[fF]", match => "%25" + match.Value[1..]));
        if (!string.Equals(routingPath, context.Request.PathBase.Value + context.Request.Path.Value,
                StringComparison.Ordinal))
            throw InvalidFilePath();

        // The ordinary file and stream routes put filePath last. Count path
        // separators in the fixed prefix without decoding encoded separators.
        int prefixSegments = endpoint.RoutePattern.PathSegments.Count - 1
            + (context.Request.PathBase.Value ?? "").Split('/', StringSplitOptions.RemoveEmptyEntries).Length;
        path = path[1..];
        for (int i = 0; i < prefixSegments; i++)
        {
            int separator = path.IndexOf('/');
            if (separator <= 0) throw InvalidFilePath();
            path = path[(separator + 1)..];
        }
        return SanitizeFileName(path.ToString());

        static FileServiceException InvalidFilePath() => new("Invalid file request path.");
    }

    /// <summary>
    /// ユーザー入力のファイルパスをサニタイズし、ディレクトリトラバーサルを防止する。
    /// </summary>
    public static string SanitizeFileName(string raw)
    {
        string decoded;
        try { decoded = Uri.UnescapeDataString(raw.TrimStart('/')); }
        catch (UriFormatException) { throw new FileServiceException("ファイル名に無効なエンコーディングが含まれています。"); }
        string normalized = decoded.Replace('\\', '/');

        // ディレクトリトラバーサル要素を除去
        var parts = normalized.Split('/', StringSplitOptions.RemoveEmptyEntries);
        var safeParts = new List<string>(parts.Length);
        foreach (var part in parts)
        {
            if (part == ".." || part == ".") continue;
            if (part.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
                throw new FileServiceException("ファイル名に使用できない文字が含まれています。");
            safeParts.Add(part);
        }

        string safe = string.Join('/', safeParts);
        if (string.IsNullOrEmpty(safe))
            throw new FileServiceException("ファイル名が無効です。");

        return safe;
    }
}

/// <summary>
/// /api/v1 ルート定義（rclone・RCX 等の外部クライアント向け）。
/// 各エンドポイントは Service へ委譲するのみで、ビジネスロジックを書かない。
/// </summary>
public static class ApiEndpoints
{
    internal static void MapLogin(IEndpointRouteBuilder api)
    {
        api.MapPost("/auth/login", async (LoginRequest req, AuthService auth, CancellationToken ct) =>
        {
            try
            {
                var res = await auth.AuthenticateAsync(req.Username, req.Password, ct);
                return res is null
                    ? Results.Unauthorized()
                    : Results.Ok(res);
            }
            catch (LoginLookupUnavailableException)
            {
                return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            }
        })
        .AllowAnonymous()
        .RequireRateLimiting("auth")
        .WithName("Login");
    }


    internal static void MapChangePassword(IEndpointRouteBuilder api)
    {
        api.MapPost("/auth/change-password", async (ChangePasswordRequest req, HttpContext ctx, AuthService auth) =>
        {
            string? username = ctx.User.Identity?.Name;
            if (string.IsNullOrEmpty(username)) return Results.Unauthorized();
            try
            {
                bool ok = await auth.ChangePasswordAsync(username, req.OldPassword, req.NewPassword);
                return ok ? Results.Ok() : Results.BadRequest(new { error = "認証に失敗しました。" });
            }
            catch (PasswordRotationBlockedException ex)
            {
                return Results.Conflict(new { code = ex.Code, error = ex.Message });
            }
        })
        .RequireRateLimiting("auth")
        .WithName("ChangePassword");
    }

    private const string EntryConditionHeader = "X-Cista-Entry-Id";

    private static bool ParseEntryCondition(HttpContext ctx, out Guid? expected)
    {
        expected = null;
        if (!ctx.Request.Headers.TryGetValue(EntryConditionHeader, out var header)) return true;
        if (header.Count != 1 || !Guid.TryParseExact(header[0], "D", out var id)) return false;
        expected = id;
        return true;
    }

    private static IResult FileWriteResult(HttpContext ctx, FileMetadata meta)
    {
        ctx.Response.Headers[EntryConditionHeader] = meta.EntryId.ToString("D");
        return Results.Ok(meta);
    }

    internal static async Task<IResult> ApplyFilePatchAsync(string volumeName, string filePath, long? offset,
        HttpContext ctx, FileService fs)
    {
        try
        {
            string fileName = PathSanitizer.SanitizeRouteFileName(ctx, filePath);
            if (ctx.Request.ContentLength is not long len || len < 0)
                return Results.StatusCode(StatusCodes.Status411LengthRequired);
            long? minimumExistingLength = null;
            long? expectedExistingLength = null;
            if (ctx.Request.Headers.TryGetValue("X-CistaNAS-Minimum-Existing-Length", out var lengths))
            {
                if (lengths.Count != 1 || lengths[0] is not string guard)
                    return Results.BadRequest();
                bool exact = guard.StartsWith("exact:", StringComparison.Ordinal);
                if (!long.TryParse(exact ? guard.AsSpan(6) : guard.AsSpan(), System.Globalization.NumberStyles.None,
                    System.Globalization.CultureInfo.InvariantCulture, out long parsed))
                    return Results.BadRequest();
                if (exact) expectedExistingLength = parsed;
                else minimumExistingLength = parsed;
            }
            var stream = ctx.Request.Body;
            if (!ParseEntryCondition(ctx, out var expected)) return Results.BadRequest();
            bool batch = string.Equals(ctx.Request.ContentType, FilePatchBatch.MediaType, StringComparison.OrdinalIgnoreCase);
            if (batch)
            {
                if (offset.HasValue) return Results.BadRequest();
                var (ranges, dataLength) = await FilePatchBatch.ReadHeaderAsync(stream, len, ctx.RequestAborted);
                return FileWriteResult(ctx, await fs.PatchBatchAsync(volumeName, fileName, ranges, stream, dataLength, ctx.RequestAborted, expected, minimumExistingLength, expectedExistingLength));
            }
            if (offset is not long singleOffset) return Results.BadRequest();
            return FileWriteResult(ctx, await fs.PatchRangeAsync(volumeName, fileName, singleOffset, stream, len, ctx.RequestAborted, expected, minimumExistingLength, expectedExistingLength));
        }
        catch (FileVersionConflictException) { return Results.StatusCode(StatusCodes.Status412PreconditionFailed); }
        catch (Exception ex) when (ex is VolumeException or FileServiceException or InvalidDataException or EndOfStreamException)
        { return Results.BadRequest(new { error = ex.Message }); }
    }

    public static IEndpointRouteBuilder MapCistaNasApi(this WebApplication app, IEndpointRouteBuilder api)
    {
        // クラウドSQLite利用時だけ同期状態を公開する。ローカルSQLiteでは404を返し、
        // 同期が不要な構成と「同期サービスが停止中」を区別する。
        api.MapGet("/admin/storage/sqlite-sync", (IServiceProvider services) =>
        {
            var sync = services.GetService<CloudSqliteSync>();
            return sync is null
                ? Results.NotFound(new { error = "クラウドSQLite同期は有効化されていません。" })
                : Results.Ok(sync.GetStatus());
        })
        .RequireAuthorization(CistaAuthorities.AdminOnly)
        .WithName("GetCloudSqliteSyncStatus");

        // ---- 自動バックアップ ----
        api.MapGet("/admin/backup", (AutoBackupService backupService) =>
        {
            return Results.Ok(backupService.GetStatus());
        })
        .RequireAuthorization(CistaAuthorities.AdminOnly)
        .WithName("GetAutoBackupStatus");

        api.MapPost("/admin/backup/run", async (AutoBackupService backupService, HttpContext ctx) =>
        {
            try
            {
                return Results.Ok(await backupService.RunOnceAsync(ctx.RequestAborted));
            }
            catch (InvalidOperationException ex)
            {
                return Results.BadRequest(new { error = ex.Message });
            }
            catch (OperationCanceledException) when (ctx.RequestAborted.IsCancellationRequested)
            {
                return Results.StatusCode(StatusCodes.Status499ClientClosedRequest);
            }
            catch (Exception ex)
            {
                return Results.Problem(
                    detail: $"自動バックアップに失敗しました: {ex.Message}",
                    statusCode: StatusCodes.Status503ServiceUnavailable);
            }
        })
        .RequireAuthorization(CistaAuthorities.AdminOnly)
        .WithName("RunAutoBackup");

        // ---- アプリケーション更新 ----
        api.MapGet("/admin/update", (ApplicationUpdateService updateService) =>
        {
            return Results.Ok(updateService.GetStatus());
        })
        .RequireAuthorization(CistaAuthorities.AdminOnly)
        .WithName("GetApplicationUpdateStatus");

        api.MapPost("/admin/update/check", (ApplicationUpdateService updateService) =>
        {
            try
            {
                return Results.Accepted("/api/v1/admin/update", updateService.RequestCheck());
            }
            catch (ApplicationUpdateException ex)
            {
                return Results.BadRequest(new { error = ex.Message });
            }
            catch (IOException ex)
            {
                return Results.Problem(
                    detail: $"更新確認要求を保存できませんでした: {ex.Message}",
                    statusCode: StatusCodes.Status503ServiceUnavailable);
            }
        })
        .RequireAuthorization(CistaAuthorities.AdminOnly)
        .WithName("RequestApplicationUpdateCheck");

        api.MapPost("/admin/update", (ApplicationUpdateRequest request, ApplicationUpdateService updateService) =>
        {
            try
            {
                return Results.Accepted("/api/v1/admin/update", updateService.RequestUpdate(request.Version));
            }
            catch (ApplicationUpdateException ex)
            {
                return Results.BadRequest(new { error = ex.Message });
            }
            catch (IOException ex)
            {
                return Results.Problem(
                    detail: $"更新要求を保存できませんでした: {ex.Message}",
                    statusCode: StatusCodes.Status503ServiceUnavailable);
            }
        })
        .RequireAuthorization(CistaAuthorities.AdminOnly)
        .WithName("RequestApplicationUpdate");

        // ---- 認証 ----
        api.MapGet("/auth/has-users", async (AccountService accountService) =>
        {
            return Results.Ok(new { hasUsers = await accountService.HasAnyUsersAsync() });
        })
        .AllowAnonymous()
        .WithName("HasUsers");

        api.MapPost("/auth/setup", async (SetupRequest req, AccountService accountService) =>
        {
            if (await accountService.HasAnyUsersAsync())
                return Results.Conflict(new { error = "初期セットアップは既に完了しています。" });
            await accountService.CreateInitialAdminAsync(req.Username, req.Password);
            return Results.Ok(new { message = "初期管理者を作成しました。" });
        })
        .AllowAnonymous()
        .RequireRateLimiting("auth")
        .WithName("Setup");

        MapLogin(api);

        MapChangePassword(api);

        // ---- ボリューム ----
        var volumes = api.MapGroup("/volumes")
            .RequireAuthorization()
            .RequireRateLimiting("api");

        volumes.MapPost("/", async (CreateVolumeRequest req, VolumeService vs, HttpContext ctx) =>
        {
            string? username = ctx.User.Identity?.Name;
            if (string.IsNullOrEmpty(username)) return Results.Unauthorized();
            try
            {
                var info = await vs.CreateAsync(req.Name, username, req.Password, req.Encrypted);
                return Results.Created($"/api/v1/volumes/{Uri.EscapeDataString(req.Name)}", info);
            }
            catch (VolumeException ex) { return Results.Conflict(new { error = ex.Message }); }
        })
        .WithName("CreateVolume");

        volumes.MapPost("/{name}/mount", async (string name, MountRequest req, VolumeService vs, HttpContext ctx) =>
        {
            string? username = ctx.User.Identity?.Name;
            if (string.IsNullOrEmpty(username)) return Results.Unauthorized();
            try
            {
                return Results.Ok(await vs.MountAsync(name, username, req.Password));
            }
            catch (VolumeException ex) { return Results.BadRequest(new { error = ex.Message }); }
        })
        .RequireAuthorization("VolumeAccessByName")
        .RequireRateLimiting("auth")
        .WithName("MountVolume");

        volumes.MapPost("/{name}/lock", async (string name, VolumeService vs, HttpContext ctx) =>
        {
            try
            {
                string? username = ctx.User.Identity?.Name;
                if (string.IsNullOrEmpty(username)) return Results.Unauthorized();
                await vs.LockAsync(name, username);
                return Results.NoContent();
            }
            catch (VolumeException ex) { return Results.BadRequest(new { error = ex.Message }); }
        })
        .RequireAuthorization(CistaAuthorities.VolumeOwner)
        .WithName("LockVolume");

        volumes.MapGet("/", async (VolumeService vs, HttpContext ctx) =>
        {
            string? username = ctx.User.Identity?.Name;
            if (string.IsNullOrEmpty(username)) return Results.Unauthorized();
            var list = await vs.ListForUserAsync(username);
            // V7 グループボリュームは /api/v7/group-volumes でのみ一覧化する。
            return Results.Ok(list.Where(volume => !volume.RequiresV5GroupTransport && !volume.RequiresV7GroupTransport));
        })
        .WithName("ListVolumes");

        volumes.MapDelete("/{name}", async (string name, VolumeService vs, HttpContext ctx) =>
        {
            string? username = ctx.User.Identity?.Name;
            if (string.IsNullOrEmpty(username)) return Results.Unauthorized();
            bool isAdmin = ctx.User.IsInRole("admin");
            try
            {
                await vs.DeleteVolumeAsync(name, username, isAdmin);
                return Results.NoContent();
            }
            catch (VolumeException ex) { return Results.BadRequest(new { error = ex.Message }); }
        })
        .RequireAuthorization(CistaAuthorities.VolumeOwnerOrAdmin)
        .WithName("DeleteVolume");

        volumes.MapPost("/{name}/grant", async (string name, GrantAccessRequest req, HttpContext ctx, VolumeService vs) =>
        {
            try
            {
                string? granter = ctx.User.Identity?.Name;
                if (string.IsNullOrEmpty(granter)) return Results.Unauthorized();
                await vs.GrantAccessAsync(name, granter, req.GranterPassword, req.TargetUsername, req.TargetPassword);
                return Results.Ok();
            }
            catch (VolumeException ex) { return Results.BadRequest(new { error = ex.Message }); }
        })
        .RequireAuthorization(CistaAuthorities.VolumeOwner)
        .WithName("GrantAccess");

        volumes.MapPost("/{name}/revoke", async (string name, RevokeAccessRequest req, HttpContext ctx, VolumeService vs) =>
        {
            try
            {
                string? revoker = ctx.User.Identity?.Name;
                if (string.IsNullOrEmpty(revoker)) return Results.Unauthorized();
                await vs.RevokeAccessAsync(name, revoker, req.TargetUsername);
                return Results.Ok();
            }
            catch (VolumeException ex) { return Results.BadRequest(new { error = ex.Message }); }
        })
        .RequireAuthorization(CistaAuthorities.VolumeOwner)
        .WithName("RevokeAccess");

        // ---- ファイル ----
        var files = api.MapGroup("/files/{volumeName}")
            .RequireAuthorization(CistaAuthorities.VolumeAccess)
            .RequireRateLimiting("api");

        // Separate from the catch-all upload route. An older server must fail
        // this request without interpreting the JSON body as file content.
        api.MapPost("/file-operations/{volumeName}/move", async (string volumeName, MoveOrdinaryFileRequest request,
            FileService fs, HttpContext ctx) =>
        {
            if (string.IsNullOrEmpty(request.Source) || request.Source.Length > 4096
                || string.IsNullOrEmpty(request.Destination) || request.Destination.Length > 4096
                || request.SourceEntryId == Guid.Empty)
                return Results.BadRequest();
            try
            {
                var source = PathSanitizer.SanitizeFileName(Uri.EscapeDataString(request.Source));
                var destination = PathSanitizer.SanitizeFileName(Uri.EscapeDataString(request.Destination));
                if (source != request.Source || destination != request.Destination) return Results.BadRequest();
                await fs.MoveFileAsync(volumeName, source, destination, request.Replace,
                    request.SourceEntryId, request.DestinationEntryId, ctx.RequestAborted);
                return Results.NoContent();
            }
            catch (FileNotFoundException) { return Results.NotFound(); }
            catch (FileMoveCollisionException) { return Results.Conflict(); }
            catch (FileVersionConflictException) { return Results.StatusCode(StatusCodes.Status412PreconditionFailed); }
            catch (Exception ex) when (ex is VolumeException or FileServiceException)
            { return Results.BadRequest(new { error = ex.Message }); }
        })
        .RequireAuthorization(CistaAuthorities.VolumeAccess)
        .RequireRateLimiting("api")
        .WithName("MoveOrdinaryFile");

        files.MapGet("/", async (string volumeName, FileService fs, HttpContext ctx) =>
        {
            try
            {
                return Results.Ok(await fs.ListAsync(volumeName));
            }
            catch (VolumeException ex) { return Results.BadRequest(new { error = ex.Message }); }
        })
        .WithName("ListFiles");

        // 整合性監査は読み取り専用だが、異常を NeedsRepair としてカタログへ記録するため
        // ボリューム所有者に限定する。全量スキャンは必要時に明示的に実行できる。
        files.MapGet("/integrity", async (string volumeName, FileService fs, HttpContext ctx) =>
        {
            try
            {
                return Results.Ok(await fs.VerifyIntegrityAsync(volumeName, ct: ctx.RequestAborted));
            }
            catch (FileServiceException ex) { return Results.BadRequest(new { error = ex.Message }); }
            catch (VolumeException ex) { return Results.BadRequest(new { error = ex.Message }); }
        })
        .RequireAuthorization(CistaAuthorities.VolumeOwner)
        .WithName("VerifyFileIntegrity");

        files.MapPost("/repair/{*filePath}", async (string volumeName, string filePath, FileService fs, HttpContext ctx) =>
        {
            try
            {
                string fileName = PathSanitizer.SanitizeRouteFileName(ctx, filePath);
                return Results.Ok(await fs.RepairAsync(volumeName, fileName, ctx.RequestAborted));
            }
            catch (FileServiceException ex) { return Results.BadRequest(new { error = ex.Message }); }
            catch (VolumeException ex) { return Results.BadRequest(new { error = ex.Message }); }
        })
        .RequireAuthorization(CistaAuthorities.VolumeOwner)
        .WithName("RepairFile");

        files.MapPost("/gc", async (string volumeName, bool? dryRun, ChunkGarbageCollector gc, HttpContext ctx) =>
        {
            try
            {
                return Results.Ok(await gc.CollectAsync(volumeName, dryRun ?? true, ctx.RequestAborted));
            }
            catch (FileServiceException ex) { return Results.BadRequest(new { error = ex.Message }); }
            catch (VolumeException ex) { return Results.BadRequest(new { error = ex.Message }); }
        })
        .RequireAuthorization(CistaAuthorities.VolumeOwner)
        .WithName("CollectOrphanChunks");

        files.MapPost("/{*filePath}", async (string volumeName, string filePath, HttpContext ctx, FileService fs) =>
        {
            try
            {
                string fileName = PathSanitizer.SanitizeRouteFileName(ctx, filePath);
                if (ctx.Request.ContentLength is not long len || len < 0)
                    return Results.StatusCode(StatusCodes.Status411LengthRequired);
                if (!ParseEntryCondition(ctx, out var expected)) return Results.BadRequest();
                var stream = ctx.Request.Body;
                var meta = await fs.UploadAsync(volumeName, fileName, stream, len, ctx.RequestAborted, expected);
                return FileWriteResult(ctx, meta);
            }
            catch (FileVersionConflictException) { return Results.StatusCode(StatusCodes.Status412PreconditionFailed); }
            catch (Exception ex) when (ex is VolumeException or FileServiceException)
            { return Results.BadRequest(new { error = ex.Message }); }
        })
        .WithName("UploadFile");

        // Use a separate method so older servers reject the request instead
        // of ignoring the precondition and applying an unconditional upload.
        files.MapPut("/{*filePath}", async (string volumeName, string filePath, HttpContext ctx, FileService fs) =>
        {
            var headers = ctx.Request.GetTypedHeaders();
            var matches = headers.IfMatch;
            var excludes = headers.IfNoneMatch;
            bool createOnly = matches.Count == 0 && excludes.Count == 1
                && excludes[0].Equals(Microsoft.Net.Http.Headers.EntityTagHeaderValue.Any);
            bool replaceOnly = excludes.Count == 0 && matches.Count == 1 && !matches[0].IsWeak
                && !matches[0].Equals(Microsoft.Net.Http.Headers.EntityTagHeaderValue.Any);
            if (!createOnly && !replaceOnly)
                return Results.StatusCode(StatusCodes.Status428PreconditionRequired);
            try
            {
                string fileName = PathSanitizer.SanitizeRouteFileName(ctx, filePath);
                if (ctx.Request.ContentLength is not long len || len < 0)
                    return Results.StatusCode(StatusCodes.Status411LengthRequired);
                if (!ParseEntryCondition(ctx, out var expected)) return Results.BadRequest();
                if (createOnly && expected.HasValue && expected.Value != Guid.Empty) return Results.BadRequest();
                var meta = createOnly
                    ? await fs.UploadAsync(volumeName, fileName, ctx.Request.Body, len, ctx.RequestAborted, Guid.Empty)
                    : await fs.ReplaceIfUnchangedAsync(volumeName, fileName, ctx.Request.Body,
                        len, matches[0].ToString(), ctx.RequestAborted, expected);
                ctx.Response.Headers.ETag = FileService.DownloadEntityTag(meta);
                return FileWriteResult(ctx, meta);
            }
            catch (FileVersionConflictException) { return Results.StatusCode(StatusCodes.Status412PreconditionFailed); }
            catch (Exception ex) when (ex is VolumeException or FileServiceException)
            { return Results.BadRequest(new { error = ex.Message }); }
        })
        .WithName("ReplaceFileIfUnchanged");

        // 部分書き込み（差分保存）。?offset=N でバイトオフセット指定、body が部分データ。
        // 既存 POST（全体上書き）とは明確に分離。サーバーは AesXtsStream のセクタ RMW で安全に部分上書き。
        files.MapPatch("/{*filePath}", ApplyFilePatchAsync)
            .WithName("PatchFileRange");

        files.MapGet("/{*filePath}", async (string volumeName, string filePath, FileService fs, HttpContext ctx, CancellationToken ct) =>
        {
            try
            {
                string fileName = PathSanitizer.SanitizeRouteFileName(ctx, filePath);
                var dl = await fs.DownloadAsync(volumeName, fileName, ct);
                return Results.Stream(dl.Stream, "application/octet-stream", dl.FileName,
                    entityTag: Microsoft.Net.Http.Headers.EntityTagHeaderValue.Parse(dl.EntityTag!),
                    enableRangeProcessing: true);
            }
            catch (FileServiceException ex) { return Results.NotFound(new { error = ex.Message }); }
            catch (VolumeException ex) { return Results.BadRequest(new { error = ex.Message }); }
        })
        .RequireRateLimiting("file-read")
        .WithName("DownloadFile");

        files.MapDelete("/{*filePath}", async (string volumeName, string filePath, FileService fs, HttpContext ctx) =>
        {
            try
            {
                string fileName = PathSanitizer.SanitizeRouteFileName(ctx, filePath);
                await fs.DeleteAsync(volumeName, fileName);
                return Results.NoContent();
            }
            catch (FileServiceException ex) { return Results.NotFound(new { error = ex.Message }); }
            catch (VolumeException ex) { return Results.BadRequest(new { error = ex.Message }); }
        })
        .WithName("DeleteFile");

        // ---- E2EE ----
        api.MapE2eeApi();

        // ---- メディアストリーミング ----
        // ストリーミングトークン発行（認証必須 + ボリュームアクセス権チェック）
        api.MapPost("/stream/token", async (StreamTokenRequest req, HttpContext ctx, StreamingTokenService sts, VolumeService vs) =>
        {
            string? username = ctx.User.Identity?.Name;
            if (string.IsNullOrEmpty(username)) return Results.Unauthorized();
            if (await vs.RequiresGroupTransportAsync(req.VolumeName)) return Results.Forbid();
            if (!await vs.HasAccessAsync(req.VolumeName, username)) return Results.Forbid();
            string token = sts.Issue(username, req.VolumeName, req.FileName);
            ctx.Response.Headers.CacheControl = "no-store";
            ctx.Response.Headers.Pragma = "no-cache";
            ctx.Response.Headers["Referrer-Policy"] = "no-referrer";
            return Results.Ok(new { token });
        })
        .RequireAuthorization()
        .RequireRateLimiting("api")
        .WithName("IssueStreamToken");

        // ストリーミングエンドポイント（短命トークン認証、Range対応）
        api.MapGet("/stream/{volumeName}/{*filePath}", async (
            string volumeName, string filePath, string? token,
            StreamingTokenService sts, VolumeService vs, FileService fs,
            HttpContext ctx) =>
        {
            // トークン検証 — ユーザー・ボリューム・ファイル名すべて照合
            if (string.IsNullOrEmpty(token)) return Results.Unauthorized();
            var validated = sts.Validate(token);
            if (validated is null) return Results.Unauthorized();
            var (user, vol, file) = validated.Value;
            if (!string.Equals(vol, volumeName, StringComparison.Ordinal)) return Results.Forbid();
            if (await vs.RequiresGroupTransportAsync(volumeName)) return Results.Forbid();
            if (!await vs.HasAccessAsync(volumeName, user)) return Results.Forbid();

            try
            {
                string fileName = PathSanitizer.SanitizeRouteFileName(ctx, filePath);
                if (!string.Equals(file, fileName, StringComparison.Ordinal)) return Results.Forbid();
                var dl = await fs.DownloadAsync(volumeName, fileName, ctx.RequestAborted);
                if (dl.EntityTag is null || !sts.TryPinContent(token, dl.EntityTag))
                {
                    await dl.Stream.DisposeAsync();
                    return Results.StatusCode(StatusCodes.Status412PreconditionFailed);
                }
                ctx.Response.Headers.CacheControl = "no-store";
                ctx.Response.Headers["Referrer-Policy"] = "no-referrer";
                return Results.Stream(dl.Stream, "application/octet-stream", dl.FileName,
                    enableRangeProcessing: true);
            }
            catch (FileServiceException) { return Results.NotFound(); }
            catch (VolumeException) { return Results.BadRequest(); }
        })
        .AllowAnonymous()
        .RequireRateLimiting("file-read")
        .WithName("StreamFile");

        // ---- グループ ----
        var groups = api.MapGroup("/groups")
            .RequireAuthorization()
            .RequireRateLimiting("api");

        groups.MapGet("/", async (GroupService gs, HttpContext ctx) =>
        {
            string? username = ctx.User.Identity?.Name;
            if (string.IsNullOrEmpty(username)) return Results.Unauthorized();
            return Results.Ok(await gs.GetGroupDtosForUserAsync(username));
        })
            .WithName("ListGroups");

        groups.MapPost("/", async (CreateGroupRequest req, HttpContext ctx, GroupService gs,
            ISharingPolicy sharingPolicy) =>
        {
            string? username = ctx.User.Identity?.Name;
            if (string.IsNullOrEmpty(username)) return Results.Unauthorized();
            // グループは共有の単位。共有無効ユーザーによる新規作成は拒否（既存グループは影響なし）。
            if (!await sharingPolicy.IsAllowedAsync(SharingAction.Send, username))
                return Results.Json(new { error = "Sharing is disabled for this account." }, statusCode: 403);
            try
            {
                await gs.CreateGroupAsync(req.GroupName, username);
                return Results.Created($"/api/v1/groups/{req.GroupName}", null);
            }
            catch (InvalidOperationException ex) { return Results.Conflict(new { error = ex.Message }); }
        })
        .WithName("CreateGroup");

        groups.MapDelete("/{groupName}", async (string groupName, HttpContext ctx, GroupService gs) =>
        {
            string? username = ctx.User.Identity?.Name;
            if (string.IsNullOrEmpty(username)) return Results.Unauthorized();
            try
            {
                await gs.DeleteGroupAsync(groupName, username);
                return Results.NoContent();
            }
            catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
        })
        .WithName("DeleteGroup");

        groups.MapPost("/{groupName}/members", async (string groupName, AddGroupMemberRequest req,
            HttpContext ctx, GroupService gs, ISharingPolicy sharingPolicy) =>
        {
            string? username = ctx.User.Identity?.Name;
            if (string.IsNullOrEmpty(username)) return Results.Unauthorized();
            // メンバー追加は共有構成操作: sender（グループオーナー）と recipient の双方が共有可能であること。
            // grant-group（ボリュームへのグループ付与）の recipient 側フィルタはここで担保される。
            if (!await sharingPolicy.IsAllowedAsync(SharingAction.Send, username))
                return Results.Json(new { error = "Sharing is disabled for this account." }, statusCode: 403);
            if (!await sharingPolicy.IsAllowedAsync(SharingAction.Receive, req.Username))
                return Results.Json(new { error = "The target user does not accept shares." }, statusCode: 409);
            try
            {
                await gs.AddMemberAsync(groupName, username, req.Username);
                return Results.Ok();
            }
            catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
        })
        .WithName("AddGroupMember");

        groups.MapDelete("/{groupName}/members/{username}", async (string groupName, string username,
            HttpContext ctx, GroupService gs) =>
        {
            string? requester = ctx.User.Identity?.Name;
            if (string.IsNullOrEmpty(requester)) return Results.Unauthorized();
            try
            {
                await gs.RemoveMemberAsync(groupName, requester, username);
                return Results.NoContent();
            }
            catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
        })
        .WithName("RemoveGroupMember");

        // ---- ボリューム グループアクセス ----
        volumes.MapPost("/{name}/grant-group", async (string name, GrantGroupAccessRequest req,
            HttpContext ctx, VolumeService vs, ISharingPolicy sharingPolicy) =>
        {
            try
            {
                string? granter = ctx.User.Identity?.Name;
                if (string.IsNullOrEmpty(granter)) return Results.Unauthorized();
                // grant-group も共有操作。sender（オーナー）の共有可否をチェックする。
                // recipient 側はグループ単位のため AddGroupMember 時の Receive チェックで担保、
                // 既存アクセスは SharingEnabled 切替で破壊しない方針。
                if (!await sharingPolicy.IsAllowedAsync(SharingAction.Send, granter))
                    return Results.Json(new { error = "Sharing is disabled for this account." }, statusCode: 403);
                await vs.GrantGroupAccessAsync(name, granter, req.GroupName);
                return Results.Ok();
            }
            catch (VolumeException ex) { return Results.BadRequest(new { error = ex.Message }); }
        })
        .RequireAuthorization(CistaAuthorities.VolumeOwner)
        .WithName("GrantGroupAccess");

        volumes.MapPost("/{name}/revoke-group", async (string name, GrantGroupAccessRequest req,
            HttpContext ctx, VolumeService vs) =>
        {
            try
            {
                string? revoker = ctx.User.Identity?.Name;
                if (string.IsNullOrEmpty(revoker)) return Results.Unauthorized();
                await vs.RevokeGroupAccessAsync(name, revoker, req.GroupName);
                return Results.Ok();
            }
            catch (VolumeException ex) { return Results.BadRequest(new { error = ex.Message }); }
        })
        .RequireAuthorization(CistaAuthorities.VolumeOwner)
        .WithName("RevokeGroupAccess");

        // ---- アカウント管理 (WASM 用) ----
        var account = api.MapGroup("/account")
            .RequireAuthorization()
            .RequireRateLimiting("api");

        account.MapGet("/users", async (AccountService accountSvc, HttpContext ctx, bool sharingOnly = false) =>
        {
            string? username = ctx.User.Identity?.Name;
            if (string.IsNullOrEmpty(username)) return Results.Unauthorized();
            // ロール（誰が admin か）は admin ユーザーにのみ開示。一般ユーザーは UserName のみ。
            // sharingOnly=true（共有先候補 picker 用）のとき SharingEnabled=false のユーザーを除外。
            // 管理者用ユーザー管理一覧は sharingOnly=false で全員を表示する。
            bool isAdmin = ctx.User.IsInRole("admin");
            return Results.Ok(await accountSvc.ListUserDtosAsync(includeRoles: isAdmin, sharingOnly: sharingOnly));
        })
        .WithName("ListUsers");

        account.MapPut("/users/{username}/sharing", async (string username, HttpContext ctx, AccountService accountSvc) =>
        {
            string? caller = ctx.User.Identity?.Name;
            if (string.IsNullOrEmpty(caller)) return Results.Unauthorized();
            if (!ctx.User.IsInRole("admin")) return Results.Forbid();

            var body = await ctx.Request.ReadFromJsonAsync<SetUserSharingRequest>();
            if (body is null) return Results.BadRequest(new { error = "リクエストボディが無効です。" });

            try
            {
                await accountSvc.SetSharingEnabledAsync(username, body.SharingEnabled);
                return Results.Ok(new { username, body.SharingEnabled });
            }
            catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
        })
        .WithName("SetUserSharingEnabled");

        account.MapPost("/users", async (HttpContext ctx, AccountService accountSvc) =>
        {
            string? caller = ctx.User.Identity?.Name;
            if (string.IsNullOrEmpty(caller)) return Results.Unauthorized();
            if (!ctx.User.IsInRole("admin")) return Results.Forbid();

            var body = await ctx.Request.ReadFromJsonAsync<CreateUserRequest>();
            if (body is null) return Results.BadRequest(new { error = "リクエストボディが無効です。" });

            try
            {
                await accountSvc.CreateUserAsync(body.Username, body.Password, body.Role ?? "user");
                return Results.Created($"/api/v1/account/users/{Uri.EscapeDataString(body.Username)}", null);
            }
            catch (Exception ex) { return Results.BadRequest(new { error = ex.Message }); }
        })
        .WithName("CreateUser");

        account.MapDelete("/users/{username}", async (string username, HttpContext ctx, AccountService accountSvc) =>
        {
            string? caller = ctx.User.Identity?.Name;
            if (string.IsNullOrEmpty(caller)) return Results.Unauthorized();
            if (!ctx.User.IsInRole("admin")) return Results.Forbid();

            try
            {
                await accountSvc.DeleteUserAsync(username);
                return Results.NoContent();
            }
            catch (Exception ex) { return Results.BadRequest(new { error = ex.Message }); }
        })
        .WithName("DeleteUser");

        // ---- 暗号化設定 (WASM 用) ----
        var settings = api.MapGroup("/settings")
            .RequireAuthorization()
            .RequireRateLimiting("api");

        // ---- 共有設定 (WASM 用) ----
        settings.MapGet("/sharing", (EncryptionSettingsService encSvc) =>
        {
            return Results.Ok(new { enabled = encSvc.CurrentSharingOptions().Enabled });
        })
        .WithName("GetSharingSettings");

        settings.MapPut("/sharing", async (HttpContext ctx, EncryptionSettingsService encSvc) =>
        {
            string? caller = ctx.User.Identity?.Name;
            if (string.IsNullOrEmpty(caller)) return Results.Unauthorized();
            if (!ctx.User.IsInRole("admin")) return Results.Forbid();

            var body = await ctx.Request.ReadFromJsonAsync<SetGlobalSharingRequest>();
            if (body is null) return Results.BadRequest(new { error = "リクエストボディが無効です。" });

            encSvc.SaveSharingOptions(body.Enabled);
            return Results.Ok(new { enabled = body.Enabled });
        })
        .WithName("SetSharingSettings");

        settings.MapGet("/encryption", (EncryptionSettingsService encSvc) =>
        {
            var vol = encSvc.CurrentVolumeOptions();
            return Results.Ok(new
            {
                DefaultEncryptionMode = vol.DefaultEncryptionMode ?? "server",
                E2eeChunkSize = vol.E2eeChunkSize > 0 ? vol.E2eeChunkSize : 1048576,
                KdfAlgorithm = string.Equals(vol.KdfAlgorithm, KdfSpec.Argon2idRaw, StringComparison.Ordinal)
                    ? KdfSpec.Argon2idRaw : KdfSpec.Argon2id,
                KdfIterations = vol.KdfIterations > 0 ? vol.KdfIterations : 600_000,
                KdfMemoryKiB = vol.KdfMemoryKiB > 0 ? vol.KdfMemoryKiB : 65536,
                KdfTimeCost = vol.KdfTimeCost > 0 ? vol.KdfTimeCost : 4,
                KdfParallelism = vol.KdfParallelism > 0 ? vol.KdfParallelism : 4,
                SectorSize = vol.SectorSize > 0 ? vol.SectorSize : 4096,
            });
        })
        .WithName("GetEncryptionSettings");

        settings.MapPut("/encryption", async (HttpContext ctx, EncryptionSettingsService encSvc) =>
        {
            string? username = ctx.User.Identity?.Name;
            if (string.IsNullOrEmpty(username)) return Results.Unauthorized();
            if (!ctx.User.IsInRole("admin")) return Results.Forbid();

            var body = await ctx.Request.ReadFromJsonAsync<UpdateEncryptionSettingsRequest>();
            if (body is null) return Results.BadRequest(new { error = "リクエストボディが無効です。" });

            try
            {
                encSvc.UpdateVolumeOptions(body);
                return Results.Ok();
            }
            catch (Exception ex) { return Results.BadRequest(new { error = ex.Message }); }
        })
        .WithName("SaveEncryptionSettings");

        return api;
    }
}

public sealed record ApplicationUpdateRequest(string? Version);
