using System.ComponentModel.DataAnnotations;
using CistaNAS.Shared.Crypto.V3;

namespace CistaNAS.Web.Models;

public sealed record V3InitializeCryptoRequest(
    [Required] byte[] AuthenticationKey,
    [Required] byte[] PasswordSalt,
    [Range(1, 1_048_576)] int MemoryCostKiB = 65536,
    [Range(1, 32)] int TimeCost = 4,
    [Range(1, 64)] int Parallelism = 4,
    [Range(1, 32)] int OutputLength = V3Constants.KeySize,
    [Range(1, int.MaxValue)] int DerivationVersion = V3Constants.DerivationVersion);

public sealed record V3ChangePasswordRequest(
    [Required] byte[] OldServerUnlockKey,
    [Required] byte[] NewAuthenticationKey,
    [Required] byte[] NewServerUnlockKey,
    [Required] byte[] NewPasswordSalt,
    [Range(1, 1_048_576)] int MemoryCostKiB = 65536,
    [Range(1, 32)] int TimeCost = 4,
    [Range(1, 64)] int Parallelism = 4,
    [Range(1, 32)] int OutputLength = V3Constants.KeySize,
    [Range(1, int.MaxValue)] int DerivationVersion = V3Constants.DerivationVersion,
    Dictionary<string, V3KeyEnvelope>? NewWrappedE2eeKeys = null,
    List<V3EncryptedIdentityPrivateKeyRecord>? EncryptedIdentityPrivateKeys = null);

public sealed record V3RegisterIdentityRequest(
    [Required] List<V3IdentityPublicKeyRecord> PublicKeys,
    [Required] List<V3EncryptedIdentityPrivateKeyRecord> EncryptedPrivateKeys);

public sealed record V3RotateServerSecretRequest([Required] byte[] ServerUnlockKey);

public sealed record V3AuthenticationRequest(
    [Required] [StringLength(128, MinimumLength = 1)] string Username,
    [Required] byte[] AuthenticationKey);

public sealed record V3CryptoParametersResponse(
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

public sealed record V3BootstrapResponse(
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

public sealed record V3CreateVolumeRequest(
    [Required] string VolumeId,
    [Required] V3KeyEnvelope WrappedE2eeVolumeKey,
    [Required] byte[] ServerUnlockKey,
    bool SharedMode = false);

public sealed record V3VolumeInfoResponse(
    int CryptoFormatVersion,
    string InstanceId,
    string VolumeId,
    int E2eeKeyEpoch,
    int ServerKeyEpoch,
    int ChunkSize,
    bool SharedMode,
    V3KeyEnvelope? WrappedE2eeVolumeKey,
    V3HybridE2eeVolumeKeyEnvelope? WrappedHybridE2eeVolumeKey);

public sealed record V3UnlockRequest(
    [Required] string SessionId,
    [Required] byte[] ServerUnlockKey);

public sealed record V3LockRequest([Required] string SessionId);

public sealed record V3UnlockResponse(
    string SessionId,
    string UserId,
    string VolumeId,
    int ServerKeyEpoch,
    DateTimeOffset ExpiresAt);

public sealed record V3CreateFileRequest(
    [Required] string FileId,
    [Required] string FileName,
    [Range(0, long.MaxValue)] long FileLength,
    [Required] V3KeyEnvelope WrappedClientFileDEK,
    [Range(1, int.MaxValue)] int ClientFileKeyGeneration = 1,
    [Range(1, int.MaxValue)] int ServerFileKeyGeneration = 1);

public sealed record V3FileInfoResponse(
    int CryptoFormatVersion,
    string InstanceId,
    string VolumeId,
    string FileId,
    string FileName,
    long FileLength,
    int ClientFileKeyGeneration,
    int ServerFileKeyGeneration,
    V3KeyEnvelope WrappedClientFileDEK,
    int ChunkCount,
    int CommittedChunkCount,
    bool IsComplete);

public sealed record V3AddMemberRequest(
    [Required] string TargetUserId,
    [Required] string SessionId,
    V3KeyEnvelope? WrappedE2eeVolumeKey,
    V3HybridE2eeVolumeKeyEnvelope? WrappedHybridE2eeVolumeKey,
    [Required] byte[] TargetServerUnlockKey);

public sealed record V3RevokeMemberRequest(
    [Required] string TargetUserId,
    [Required] string SessionId,
    Dictionary<string, V3KeyEnvelope>? UserWrappedE2eeKeys,
    Dictionary<string, V3HybridE2eeVolumeKeyEnvelope>? UserWrappedHybridE2eeKeys,
    [Required] Dictionary<string, byte[]> RemainingServerUnlockKeys);
