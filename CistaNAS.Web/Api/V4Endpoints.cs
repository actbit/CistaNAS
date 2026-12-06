using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V4;
using CistaNAS.Web.Crypto.V4;
using CistaNAS.Web.Models;
using CistaNAS.Web.Services;

namespace CistaNAS.Web.Api;

/// <summary>CistaNAS v4 専用 API。旧 /e2ee API と暗号形式を混在させない。</summary>
public static class V4Endpoints
{
    public static IEndpointRouteBuilder MapV4Api(this IEndpointRouteBuilder api)
    {
        var v4 = api.MapGroup("/v4").RequireRateLimiting("api");

        v4.MapGet("/crypto/parameters/{username}", async (
            string username, V4CryptoService crypto, HttpContext ctx) =>
        {
            try
            {
                var result = await crypto.GetParametersAsync(username, ctx.RequestAborted);
                return Results.Ok(result);
            }
            catch (CryptoSuiteDisabledException ex) { return Results.Json(new { error = ex.Message }, statusCode: 503); }
        }).AllowAnonymous().RequireRateLimiting("auth");

        v4.MapPost("/auth/login", async (
            V4AuthenticationRequest request, V4CryptoService crypto, HttpContext ctx) =>
        {
            var result = await crypto.AuthenticateAsync(request.Username, request.AuthenticationKey, ctx.RequestAborted);
            return result is null ? Results.Unauthorized() : Results.Ok(result);
        }).AllowAnonymous().RequireRateLimiting("auth");

        var secured = v4.MapGroup("").RequireAuthorization();
        secured.MapGet("/crypto/bootstrap", async (
            V4CryptoService crypto, HttpContext ctx) =>
        {
            try
            {
                var result = await crypto.GetBootstrapAsync(CurrentUsername(ctx), ctx.RequestAborted);
                return result is null ? Results.NotFound() : Results.Ok(result);
            }
            catch (CryptoSuiteDisabledException ex) { return Results.Json(new { error = ex.Message }, statusCode: 503); }
        });
        secured.MapPost("/crypto/initialize", async (
            V4InitializeCryptoRequest request, V4CryptoService crypto, HttpContext ctx) =>
            await Run(ctx, () => crypto.InitializeAsync(CurrentUsername(ctx), request, ctx.RequestAborted)));

        secured.MapPost("/crypto/change-password", async (
            V4ChangePasswordRequest request, V4CryptoService crypto, HttpContext ctx) =>
            await Run(ctx, () => crypto.ChangePasswordAsync(CurrentUsername(ctx), request, ctx.RequestAborted)));

        secured.MapPost("/crypto/identity", async (
            V4RegisterIdentityRequest request, V4CryptoService crypto, HttpContext ctx) =>
            await Run(ctx, () => crypto.RegisterIdentityAsync(CurrentUsername(ctx), request, ctx.RequestAborted)));

        secured.MapPost("/crypto/rotate-server-secret", async (
            V4RotateServerSecretRequest request, V4CryptoService crypto, HttpContext ctx) =>
            await Run(ctx, () => crypto.RotateServerUserSecretAsync(CurrentUsername(ctx), request, ctx.RequestAborted)));

        secured.MapGet("/crypto/identity/{userId}", async (
            string userId, V4CryptoService crypto, HttpContext ctx) =>
            await Run(ctx, () => crypto.GetIdentityPublicKeysAsync(userId, ctx.RequestAborted)));

        secured.MapGet("/crypto/identity/private", async (
            V4CryptoService crypto, HttpContext ctx) =>
            await Run(ctx, () => crypto.GetEncryptedIdentityPrivateKeysAsync(CurrentUsername(ctx), ctx.RequestAborted)));

        secured.MapPost("/volumes", async (
            V4CreateVolumeRequest request, V4CryptoService crypto, AccountService accounts, HttpContext ctx) =>
            await Run(ctx, async () =>
            {
                var user = await accounts.FindAsync(CurrentUsername(ctx))
                    ?? throw new UnauthorizedAccessException();
                return await crypto.CreateVolumeAsync(user.Id, request, ctx.RequestAborted);
            }));

        secured.MapGet("/volumes/{volumeId}", async (
            string volumeId, V4CryptoService crypto, AccountService accounts, HttpContext ctx) =>
        {
            try
            {
                var user = await accounts.FindAsync(CurrentUsername(ctx))
                    ?? throw new UnauthorizedAccessException();
                var result = await crypto.GetVolumeAsync(user.Id, volumeId, ctx.RequestAborted);
                return result is null ? Results.NotFound() : Results.Ok(result);
            }
            catch (CryptoSuiteDisabledException ex) { return Results.Json(new { error = ex.Message }, statusCode: 503); }
            catch (UnauthorizedAccessException ex) { return Results.Json(new { error = ex.Message }, statusCode: 403); }
            catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
            catch (InvalidDataException ex) { return Results.BadRequest(new { error = ex.Message }); }
            catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
        });

        secured.MapPost("/volumes/{volumeId}/unlock", async (
            string volumeId, V4UnlockRequest request, V4CryptoService crypto,
            AccountService accounts, HttpContext ctx) =>
            await Run(ctx, async () =>
            {
                var user = await accounts.FindAsync(CurrentUsername(ctx))
                    ?? throw new UnauthorizedAccessException();
                return await crypto.UnlockAsync(user.Id, volumeId, request, ctx.RequestAborted);
            }));

        secured.MapPost("/volumes/{volumeId}/lock", async (
            string volumeId, V4LockRequest request, V4CryptoService crypto,
            AccountService accounts, HttpContext ctx) =>
        {
            _ = volumeId;
            var user = await accounts.FindAsync(CurrentUsername(ctx));
            return user is not null && crypto.Lock(user.Id, request.SessionId)
                ? Results.NoContent()
                : Results.NotFound();
        });

        secured.MapPost("/volumes/{volumeId}/files", async (
            string volumeId, V4CreateFileRequest request, V4CryptoService crypto,
            AccountService accounts, HttpContext ctx) =>
            await Run(ctx, async () =>
            {
                var user = await accounts.FindAsync(CurrentUsername(ctx))
                    ?? throw new UnauthorizedAccessException();
                // セッション識別子は create-file の request に含める代わりに
                // SessionId を専用ヘッダーから受け取る。
                string sessionId = ctx.Request.Headers["X-CistaNAS-V4-Session"].ToString();
                if (string.IsNullOrWhiteSpace(sessionId)) throw new UnauthorizedAccessException("v4 解錠セッションが必要です。");
                return await crypto.CreateFileAsync(user.Id, volumeId, sessionId, request, ctx.RequestAborted);
            }));

        secured.MapGet("/volumes/{volumeId}/files/{fileId}", async (
            string volumeId, string fileId, V4CryptoService crypto,
            AccountService accounts, HttpContext ctx) =>
        {
            try
            {
                var user = await accounts.FindAsync(CurrentUsername(ctx))
                    ?? throw new UnauthorizedAccessException();
                var result = await crypto.GetFileAsync(user.Id, volumeId, fileId,
                    SessionHeader(ctx), ctx.RequestAborted);
                return result is null ? Results.NotFound() : Results.Ok(result);
            }
            catch (CryptoSuiteDisabledException ex) { return Results.Json(new { error = ex.Message }, statusCode: 503); }
            catch (UnauthorizedAccessException ex) { return Results.Json(new { error = ex.Message }, statusCode: 403); }
            catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
            catch (InvalidDataException ex) { return Results.BadRequest(new { error = ex.Message }); }
            catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
        });

        secured.MapGet("/volumes/{volumeId}/files", async (
            string volumeId, V4CryptoService crypto, AccountService accounts, HttpContext ctx) =>
            await Run(ctx, async () =>
            {
                var user = await accounts.FindAsync(CurrentUsername(ctx))
                    ?? throw new UnauthorizedAccessException();
                return await crypto.ListFilesAsync(user.Id, volumeId,
                    SessionHeader(ctx), ctx.RequestAborted);
            }));

        secured.MapDelete("/volumes/{volumeId}/files/{fileId}", async (
            string volumeId, string fileId, V4CryptoService crypto,
            AccountService accounts, HttpContext ctx) =>
            await Run(ctx, async () =>
            {
                var user = await accounts.FindAsync(CurrentUsername(ctx))
                    ?? throw new UnauthorizedAccessException();
                await crypto.DeleteFileAsync(user.Id, volumeId, fileId,
                    SessionHeader(ctx), ctx.RequestAborted);
            }));

        secured.MapPut("/volumes/{volumeId}/files/{fileId}/chunks/{chunkIndex}", async (
            string volumeId, string fileId, int chunkIndex, V4CryptoService crypto,
            AccountService accounts, HttpContext ctx) =>
        {
            try
            {
                var user = await accounts.FindAsync(CurrentUsername(ctx))
                    ?? throw new UnauthorizedAccessException();
                string sessionId = SessionHeader(ctx);
                if (ctx.Request.ContentLength is not long length || length < 1)
                    return Results.StatusCode(StatusCodes.Status411LengthRequired);
                await crypto.UploadInnerChunkAsync(user.Id, volumeId, fileId, sessionId,
                    chunkIndex, ctx.Request.Body, length, ctx.RequestAborted);
                return Results.NoContent();
            }
            catch (CryptoSuiteDisabledException ex) { return Results.Json(new { error = ex.Message }, statusCode: 503); }
            catch (UnauthorizedAccessException ex) { return Results.Json(new { error = ex.Message }, statusCode: 403); }
            catch (Exception ex) when (ex is ArgumentException or InvalidDataException or InvalidOperationException or CryptographicException)
            { return Results.BadRequest(new { error = ex is CryptographicException ? "v4 暗号検証に失敗しました。" : ex.Message }); }
        });

        secured.MapGet("/volumes/{volumeId}/files/{fileId}/chunks/{chunkIndex}", async (
            string volumeId, string fileId, int chunkIndex, V4CryptoService crypto,
            AccountService accounts, HttpContext ctx) =>
        {
            try
            {
                var user = await accounts.FindAsync(CurrentUsername(ctx))
                    ?? throw new UnauthorizedAccessException();
                byte[] inner = await crypto.DownloadInnerChunkAsync(user.Id, volumeId, fileId,
                    SessionHeader(ctx), chunkIndex, ctx.RequestAborted);
                // クライアントがレスポンスを要求チャンクに結び付けられるよう、
                // サーバーが検証したコミット済みrevisionを返す。
                // DownloadInnerChunkAsync がマニフェスト照合済みの本文を返すため、
                // その検証済みコンテキストからrevisionだけを専用ヘッダーで返す。
                V4InnerChunkEnvelope parsed = OuterChunkCrypto.ParseInner(inner);
                try
                {
                    ctx.Response.Headers["X-CistaNAS-V4-Revision"] =
                        parsed.Context.Revision.ToString(System.Globalization.CultureInfo.InvariantCulture);
                }
                finally
                {
                    OuterChunkCrypto.Clear(parsed);
                }
                return Results.File(inner, "application/octet-stream");
            }
            catch (CryptoSuiteDisabledException ex) { return Results.Json(new { error = ex.Message }, statusCode: 503); }
            catch (UnauthorizedAccessException ex) { return Results.Json(new { error = ex.Message }, statusCode: 403); }
            catch (FileNotFoundException ex) { return Results.NotFound(new { error = ex.Message }); }
            catch (Exception ex) when (ex is ArgumentException or InvalidDataException or InvalidOperationException or CryptographicException)
            { return Results.BadRequest(new { error = ex is CryptographicException ? "v4 暗号検証に失敗しました。" : ex.Message }); }
        });

        secured.MapPost("/volumes/{volumeId}/members", async (
            string volumeId, V4AddMemberRequest request, V4CryptoService crypto,
            AccountService accounts, HttpContext ctx) =>
            await Run(ctx, async () =>
            {
                var user = await accounts.FindAsync(CurrentUsername(ctx))
                    ?? throw new UnauthorizedAccessException();
                return await crypto.AddMemberAsync(user.Id, volumeId, request, ctx.RequestAborted);
            }));

        secured.MapPost("/volumes/{volumeId}/revoke", async (
            string volumeId, V4RevokeMemberRequest request, V4CryptoService crypto,
            AccountService accounts, HttpContext ctx) =>
            await Run(ctx, async () =>
            {
                var user = await accounts.FindAsync(CurrentUsername(ctx))
                    ?? throw new UnauthorizedAccessException();
                return await crypto.RevokeMemberAsync(user.Id, volumeId, request, ctx.RequestAborted);
            }));

        secured.MapPost("/volumes/{volumeId}/sessions/lock-all", async (
            string volumeId, V4ServerUnlockService unlock, AccountService accounts, HttpContext ctx) =>
        {
            var user = await accounts.FindAsync(CurrentUsername(ctx));
            if (user is null) return Results.Unauthorized();
            return Results.Ok(new { lockedSessions = unlock.LockAllForUserAndVolume(user.Id, volumeId) });
        });

        return v4;
    }

    private static string CurrentUsername(HttpContext ctx)
        => ctx.User.Identity?.Name ?? throw new UnauthorizedAccessException();

    private static string SessionHeader(HttpContext ctx)
    {
        string value = ctx.Request.Headers["X-CistaNAS-V4-Session"].ToString();
        if (string.IsNullOrWhiteSpace(value))
            throw new UnauthorizedAccessException("v4 解錠セッションが必要です。");
        return value;
    }

    private static async Task<IResult> Run<T>(HttpContext ctx, Func<Task<T>> action)
    {
        try
        {
            return Results.Ok(await action());
        }
        catch (CryptoSuiteDisabledException ex) { return Results.Json(new { error = ex.Message }, statusCode: 503); }
        catch (UnauthorizedAccessException ex) { return Results.Json(new { error = ex.Message }, statusCode: 403); }
        catch (CryptographicException) { return Results.BadRequest(new { error = "v4 暗号検証に失敗しました。" }); }
        catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
        catch (InvalidDataException ex) { return Results.BadRequest(new { error = ex.Message }); }
        catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
    }

    private static async Task<IResult> Run(HttpContext ctx, Func<Task> action)
    {
        try
        {
            await action();
            return Results.NoContent();
        }
        catch (CryptoSuiteDisabledException ex) { return Results.Json(new { error = ex.Message }, statusCode: 503); }
        catch (UnauthorizedAccessException ex) { return Results.Json(new { error = ex.Message }, statusCode: 403); }
        catch (CryptographicException) { return Results.BadRequest(new { error = "v4 暗号検証に失敗しました。" }); }
        catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
        catch (InvalidDataException ex) { return Results.BadRequest(new { error = ex.Message }); }
        catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
    }
}
