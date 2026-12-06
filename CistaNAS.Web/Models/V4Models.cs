using System.ComponentModel.DataAnnotations;
using CistaNAS.Shared.Crypto.V4;

namespace CistaNAS.Web.Models;

public sealed record V4InitializeCryptoRequest(
    [Required] byte[] AuthenticationKey,
    [Required] byte[] PasswordSalt,
    [Range(1, 1_048_576)] int MemoryCostKiB = 65536,
    [Range(1, 32)] int TimeCost = 4,
    [Range(1, 64)] int Parallelism = 4,
    [Range(1, 32)] int OutputLength = V4Constants.KeySize,
    [Range(1, int.MaxValue)] int DerivationVersion = V4Constants.DerivationVersion);

public sealed record V4ChangePasswordRequest(
    [Required] byte[] OldServerUnlockKey,
    [Required] byte[] NewAuthenticationKey,
    [Required] byte[] NewServerUnlockKey,
    [Required] byte[] NewPasswordSalt,
    [Range(1, 1_048_576)] int MemoryCostKiB = 65536,
    [Range(1, 32)] int TimeCost = 4,
    [Range(1, 64)] int Parallelism = 4,
    [Range(1, 32)] int OutputLength = V4Constants.KeySize,
    [Range(1, int.MaxValue)] int DerivationVersion = V4Constants.DerivationVersion,
    Dictionary<string, V4KeyEnvelope>? NewWrappedE2eeKeys = null,
    List<V4EncryptedIdentityPrivateKeyRecord>? EncryptedIdentityPrivateKeys = null);

public sealed record V4RegisterIdentityRequest(
    [Required] List<V4IdentityPublicKeyRecord> PublicKeys,
    [Required] List<V4EncryptedIdentityPrivateKeyRecord> EncryptedPrivateKeys);

public sealed record V4RotateServerSecretRequest([Required] byte[] ServerUnlockKey);

public sealed record V4AuthenticationRequest(
    [Required] [StringLength(128, MinimumLength = 1)] string Username,
    [Required] byte[] AuthenticationKey);

public sealed record V4CryptoParametersResponse(
    int CryptoFormatVersion,
    string InstanceId,
    string UserId,
    byte[] PasswordSalt,
    string KdfAlgorithm,
    int KdfVersion,
    int MemoryCostKiB,
    int TimeCost,
    int Parallelism,
    int OutputLength,
    int DerivationVersion);

public sealed record V4BootstrapResponse(
    int CryptoFormatVersion,
    string InstanceId,
    string UserId,
    string KdfAlgorithm,
    int KdfVersion,
    int MemoryCostKiB,
    int TimeCost,
    int Parallelism,
    int OutputLength,
    int DerivationVersion);

public sealed record V4CreateVolumeRequest(
    [Required] string VolumeId,
    [Required] V4KeyEnvelope WrappedE2eeVolumeKey,
    [Required] byte[] ServerUnlockKey,
    bool SharedMode = false);

public sealed record V4VolumeInfoResponse(
    int CryptoFormatVersion,
    string InstanceId,
    string VolumeId,
    int E2eeKeyEpoch,
    int ServerKeyEpoch,
    int ChunkSize,
    bool SharedMode,
    V4KeyEnvelope? WrappedE2eeVolumeKey,
    V4HybridE2eeVolumeKeyEnvelope? WrappedHybridE2eeVolumeKey);

public sealed record V4UnlockRequest(
    [Required] string SessionId,
    [Required] byte[] ServerUnlockKey);

public sealed record V4LockRequest([Required] string SessionId);

public sealed record V4UnlockResponse(
    string SessionId,
    string UserId,
    string VolumeId,
    int ServerKeyEpoch,
    DateTimeOffset ExpiresAt);

public sealed record V4CreateFileRequest(
    [Required] string FileId,
    [Required] string FileName,
    [Range(0, long.MaxValue)] long FileLength,
    [Required] V4KeyEnvelope WrappedClientFileDEK,
    [Range(1, int.MaxValue)] int ClientFileKeyGeneration = 1,
    [Range(1, int.MaxValue)] int ServerFileKeyGeneration = 1);

public sealed record V4FileInfoResponse(
    int CryptoFormatVersion,
    string InstanceId,
    string VolumeId,
    string FileId,
    string FileName,
    long FileLength,
    int ClientFileKeyGeneration,
    int ServerFileKeyGeneration,
    V4KeyEnvelope WrappedClientFileDEK,
    int ChunkCount,
    int CommittedChunkCount,
    bool IsComplete);

public sealed record V4AddMemberRequest(
    [Required] string TargetUserId,
    [Required] string SessionId,
    V4KeyEnvelope? WrappedE2eeVolumeKey,
    V4HybridE2eeVolumeKeyEnvelope? WrappedHybridE2eeVolumeKey,
    [Required] byte[] TargetServerUnlockKey);

public sealed record V4RevokeMemberRequest(
    [Required] string TargetUserId,
    [Required] string SessionId,
    Dictionary<string, V4KeyEnvelope>? UserWrappedE2eeKeys,
    Dictionary<string, V4HybridE2eeVolumeKeyEnvelope>? UserWrappedHybridE2eeKeys,
    [Required] Dictionary<string, byte[]> RemainingServerUnlockKeys);
