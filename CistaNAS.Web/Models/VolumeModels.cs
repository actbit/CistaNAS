using System.ComponentModel.DataAnnotations;

namespace CistaNAS.Web.Models;

public sealed record CreateVolumeRequest(
    [Required] [StringLength(64, MinimumLength = 1)] string Name,
    string? Username,
    [StringLength(256)] string? Password,
    bool Encrypted = true);

// The route and authenticated principal supply the authoritative name and user.
// Older clients send only the password; optional legacy fields remain accepted.
public sealed record MountRequest(
    string? Name = null,
    string? Username = null,
    string? Password = null);

// Existing-account lookups and verification/unwrapping of existing secrets
// retain their historical contract. New account/volume passwords are bounded.
// The service still rejects missing/empty secrets and verifies authorization.
public sealed record GrantAccessRequest(
    [Required] string TargetUsername,
    [Required(AllowEmptyStrings = true)] [MinLength(1)] string TargetPassword,
    [Required(AllowEmptyStrings = true)] [MinLength(1)] string GranterPassword);

public sealed record RevokeAccessRequest([Required] string TargetUsername);

public sealed record ChangePasswordRequest(
    [Required] string OldPassword,
    [Required] [StringLength(256, MinimumLength = 8)] string NewPassword);

/// <summary>ボリューム一覧表示用。</summary>
public sealed record VolumeInfo(
    string Name, bool IsMounted, bool Encrypted, string OwnerUser,
    DateTimeOffset CreatedAt, IReadOnlyList<string> AuthorizedUsers,
    string EncryptionMode = "server",
    string CipherAlgorithm = "chacha20",
    int KeySize = 256,
    IReadOnlyList<string> AuthorizedGroups = null!,
    bool IsHome = false,
    Dictionary<string, string>? UserWrapTypes = null,
    bool RequiresV5GroupTransport = false,
    bool RequiresV7GroupTransport = false,
    bool UsesChaCha20Chunks = false);

/// <summary>ボリューム操作の業務エラー。</summary>
public sealed class VolumeException : Exception
{
    internal bool IsNotMounted { get; init; }
    public VolumeException(string message) : base(message) { }
    public VolumeException(string message, Exception innerException) : base(message, innerException) { }
}

/// <summary>E2EE wrapped key 取得レスポンス（GetWrappedKey API）。</summary>
public sealed record WrappedKeyResponse(
    string WrapType,
    KdfResponse Kdf,
    WrappedMasterKeyResponse WrappedMasterKey,
    string? EphemeralPublicKey,
    string? KemCiphertext,
    int ChunkSize);

/// <summary>ボリュームヘッダ KdfParams の API 表現。algorithm=="argon2id" は Argon2id+PBKDF2 合成。</summary>
public sealed record KdfResponse(string Algorithm, int Iterations, int MemoryKiB, int Parallelism, int TimeCost, string Salt);

public sealed record WrappedMasterKeyResponse(string Algorithm, string Nonce, string Ciphertext, string Tag);
