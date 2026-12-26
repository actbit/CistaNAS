using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Client.Services;

// Only server-side unlock/authentication is available in the viewer build.
public sealed partial class MountService
{
    public static bool SupportsDriveMount => false;

    public Task MountE2eeAsync(string volumeName, string driveLetter, CistaNasApiClient api,
        string username, string password, string e2eePassword) => Unsupported();
    public Task MountServerAsync(string volumeName, string driveLetter, CistaNasApiClient api,
        string username, string password) => Unsupported();
    public Task MountPlainAsync(string volumeName, string driveLetter, CistaNasApiClient api) => Unsupported();
    internal Task MountV8OwnerReadOnlyAsync(string mountKey, string driveLetter,
        CistaNasV8SigningIdentityClient client, V8OwnerVolumesSession owner, V8OwnOwnerVolume volume,
        V8ContactIdentityCard card, ReadOnlyMemory<byte> volumePassword, CancellationToken loginLifetime)
        => Unsupported();

    internal Task<V8DriveObservation> MountV8OwnerWritableAsync(string mountKey, string driveLetter,
        CistaNasV8SigningIdentityClient client, V8OwnSigningIdentity identity, V8OwnerVolumesSession owner,
        V8OwnOwnerVolume volume, V8ContactIdentityCard card, ReadOnlyMemory<byte> volumePassword,
        ReadOnlyMemory<byte> communicationPassword, CancellationToken loginLifetime)
        => Task.FromException<V8DriveObservation>(new PlatformNotSupportedException("このビルドはアプリ内閲覧専用です。"));

    public Task UnmountAsync(string volumeName) => Unsupported();
    public Task UnmountAllAsync() => Task.CompletedTask;
    public bool IsMounted(string volumeName) => false;
    public string? GetMountPoint(string volumeName) => null;

    private static Task Unsupported() =>
        Task.FromException(new PlatformNotSupportedException("このビルドはアプリ内閲覧専用です。"));
}
