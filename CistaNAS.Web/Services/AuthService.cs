using System.Security.Claims;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Crypto;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Models;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Npgsql;

namespace CistaNAS.Web.Services;

/// <summary>
/// 認証ビジネスロジック：パスワード検証と JWT 発行・検証。
/// 状態を持たないため Scoped 登録。Controllers / Blazor / /api/v1 から呼ばれる。
/// </summary>
public sealed class AuthService(
    AccountService accountService,
    JwtSigningKey signingKey,
    IOptions<CistaNasOptions> options,
    ILogger<AuthService> logger)
{
    /// <summary>
    /// 資格情報を検証し、成功時に JWT を発行する。失敗時は null。
    /// ロックアウト状態のユーザーは拒否し、失敗回数を追跡する。
    /// </summary>
    public async Task<LoginResponse?> AuthenticateAsync(string username, string password, CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(username) || string.IsNullOrEmpty(password))
            return null;

        var user = await FindLoginUserWithOneRetryAsync(() => accountService.FindAsync(username), ct);
        ct.ThrowIfCancellationRequested();
        if (user is null)
        {
            // ユーザーが存在しない場合もダミー計算を実行してタイミングを均一化（ユーザー列挙対策）
            Argon2Hasher.RunDummy();
            logger.LogWarning("ログイン失敗: ユーザー '{Username}'", username);
            return null;
        }

        // ロックアウト状態のチェック（JWT ログイン・WebDAV 共通）
        if (await accountService.IsLockedOutAsync(user))
        {
            logger.LogWarning("ログイン拒否（ロックアウト中）: ユーザー '{Username}'", username);
            return null;
        }

        if (!await accountService.CheckPasswordAsync(user, password))
        {
            // 認証失敗回数をインクリメント（ロックアウトポリシーに連動）
            await accountService.AccessFailedAsync(user);
            logger.LogWarning("ログイン失敗: ユーザー '{Username}'", username);
            return null;
        }

        // 認証成功時に失敗カウンタをリセット。競合などで永続化できなければ
        // 古い認証状態でトークンを発行しない。再試行は新しい認証要求で行う。
        if (!await accountService.ResetAccessFailedCountAsync(user))
            return null;

        logger.LogInformation("ログイン成功: ユーザー '{Username}'", username);
        return await IssueTokenAsync(user);
    }

    // Only the first, read-only query is safe to repeat. Do not retry password
    // checking, lockout counter updates, or token issuance.
    internal static async Task<ApplicationUser?> FindLoginUserWithOneRetryAsync(
        Func<Task<ApplicationUser?>> findUser, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        try
        {
            return await findUser();
        }
        catch (Exception ex) when (IsDatabaseConnectionInterruption(ex))
        {
            // The driver discards the broken connector before the next query.
            ct.ThrowIfCancellationRequested();
            try
            {
                return await findUser();
            }
            catch (Exception retryError) when (IsDatabaseConnectionInterruption(retryError))
            {
                ct.ThrowIfCancellationRequested();
                throw new LoginLookupUnavailableException(retryError);
            }
        }
    }

    private static bool IsDatabaseConnectionInterruption(Exception error)
    {
        // EF wraps provider-classified transient failures in InvalidOperationException.
        var cause = error is InvalidOperationException { InnerException: NpgsqlException inner } ? inner : error;
        return cause switch
        {
            PostgresException { SqlState: PostgresErrorCodes.AdminShutdown
                or PostgresErrorCodes.CrashShutdown or PostgresErrorCodes.CannotConnectNow } => true,
            PostgresException => false,
            NpgsqlException { IsTransient: true, InnerException: IOException
                or System.Net.Sockets.SocketException or TimeoutException } => true,
            _ => false
        };
    }

    public async Task<LoginResponse> IssueTokenAsync(ApplicationUser user)
    {
        var jwt = options.Value.Jwt;
        var now = DateTimeOffset.UtcNow;
        var expires = now.AddMinutes(jwt.AccessTokenMinutes);

        var roles = await accountService.GetRolesAsync(user);
        var claims = new List<Claim>
        {
            new Claim(JwtRegisteredClaimNames.Sub, user.UserName ?? user.Id),
            new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString("D")),
            new Claim(ClaimTypes.Name, user.UserName ?? user.Id),
            // 認証失効用: SecurityStamp をトークンへ bind する。
            // パスワード変更・ロール変更・ユーザー削除で stamp が変わると
            // OnTokenValidated の検査で既発行トークンが拒否される。
            new Claim("secst", user.SecurityStamp ?? ""),
        };
        foreach (var r in roles)
            claims.Add(new Claim(ClaimTypes.Role, r));

        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = jwt.Issuer,
            Audience = jwt.Audience,
            IssuedAt = now.UtcDateTime,
            NotBefore = now.UtcDateTime,
            Expires = expires.UtcDateTime,
            Subject = new ClaimsIdentity(claims),
            SigningCredentials = new SigningCredentials(
                new SymmetricSecurityKey(signingKey.Value),
                SecurityAlgorithms.HmacSha256),
        };

        string token = new JsonWebTokenHandler().CreateToken(descriptor);
        return new LoginResponse(token, "Bearer", expires);
    }

    /// <summary>
    /// JWT を検証し ClaimsPrincipal を返す（Blazor ログイン状態復元用）。失敗時は null。
    /// </summary>
    public async Task<ClaimsPrincipal?> ValidateTokenAsync(string token)
    {
        if (string.IsNullOrWhiteSpace(token)) return null;

        var jwt = options.Value.Jwt;
        var result = await new JsonWebTokenHandler().ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = jwt.Issuer,
            ValidateAudience = true,
            ValidAudience = jwt.Audience,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(signingKey.Value),
            ValidateLifetime = true,
            ValidAlgorithms = [SecurityAlgorithms.HmacSha256],
            ClockSkew = TimeSpan.FromSeconds(30),
        });

        return result.IsValid ? new ClaimsPrincipal(result.ClaimsIdentity) : null;
    }

    /// <summary>
    /// ユーザー名から ClaimsPrincipal を構築する（Basic 認証ハンドラ用）。
    /// JWT 再検証を回避し、DB から直接ロールを取得する。
    /// </summary>
    public async Task<ClaimsPrincipal?> GetPrincipalAsync(string username)
    {
        var user = await accountService.FindAsync(username);
        if (user is null) return null;
        var roles = await accountService.GetRolesAsync(user);
        var claims = new List<Claim>
        {
            new(ClaimTypes.Name, username),
        };
        foreach (var r in roles)
            claims.Add(new Claim(ClaimTypes.Role, r));
        return new ClaimsPrincipal(new ClaimsIdentity(claims, "BasicAuth"));
    }

    /// <summary>パスワードを変更し、全ボリュームの KEK を再ラップ。</summary>
    public async Task<bool> ChangePasswordAsync(string username, string oldPassword, string newPassword)
    {
        return await accountService.ChangePasswordAsync(username, oldPassword, newPassword);
    }
}

internal sealed class LoginLookupUnavailableException(Exception innerException)
    : Exception("The login database is temporarily unavailable.", innerException);
