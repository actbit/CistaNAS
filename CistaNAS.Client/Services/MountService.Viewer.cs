using CistaNAS.Client.Api;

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
    public Task UnmountAsync(string volumeName) => Unsupported();
    public Task UnmountAllAsync() => Task.CompletedTask;
    public bool IsMounted(string volumeName) => false;
    public string? GetMountPoint(string volumeName) => null;

    private static Task Unsupported() =>
        Task.FromException(new PlatformNotSupportedException("このビルドはアプリ内閲覧専用です。"));
}
