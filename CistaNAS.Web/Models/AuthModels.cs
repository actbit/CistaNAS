using System.ComponentModel.DataAnnotations;

namespace CistaNAS.Web.Models;

/// <summary>ログイン要求（/api/v1/auth/login・Blazor ログイン共通）。</summary>
// Existing credentials can predate HTTP length validation. Authentication must
// still verify the exact stored identity/password; new credentials are bounded
// by SetupRequest/CreateUserRequest/ChangePasswordRequest.NewPassword.
public sealed record LoginRequest(
    [Required] string Username,
    [Required] string Password);

/// <summary>初期セットアップ要求（/api/v1/auth/setup）。</summary>
public sealed record SetupRequest(
    [Required] [StringLength(128, MinimumLength = 1)] string Username,
    [Required] [StringLength(256, MinimumLength = 8)] string Password);

/// <summary>ログイン成功時に返す JWT。</summary>
public sealed record LoginResponse(string AccessToken, string TokenType, DateTimeOffset ExpiresAt);

/// <summary>users.json に永続化するユーザアカウント。</summary>
public sealed class UserAccount
{
    public required string Username { get; set; }
    public required string PasswordHash { get; set; }
    public string Role { get; set; } = "admin";

    /// <summary>Base64 の V7 複合公開鍵、旧 ECDH P-256 または ML-KEM-768 公開鍵。null は未生成。</summary>
    public string? PublicKey { get; set; }
}
