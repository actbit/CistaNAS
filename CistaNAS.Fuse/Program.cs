using System.Security.Cryptography;
using System.Runtime.InteropServices;
using CistaNAS.Client.Api;
using CistaNAS.Client.Services;
using CistaNAS.FileSystem;
using CistaNAS.FileSystem.Fuse;

namespace CistaNAS.Fuse;

internal static class Program
{
    private const string Usage = "Usage: cistanas-fuse [--direct-io | --smb3-bridge] <server-url> <username> <e2ee-volume> <empty-mount-directory>";

    public static async Task<int> Main(string[] args)
    {
        if (args is ["--help"] or ["-h"])
        {
            Console.WriteLine(Usage);
            Console.WriteLine("Linux FUSE3; read-only and foreground. Passwords are prompted without echo.");
            Console.WriteLine("--direct-io bypasses the Linux page cache but may prevent shared mmap.");
            Console.WriteLine("--smb3-bridge produces a private read-only mount for a separately configured local Samba service; it does not start Samba.");
            return 0;
        }

        bool directIo = args is ["--direct-io", _, _, _, _];
        bool smbBridge = args is ["--smb3-bridge", _, _, _, _];
        if (!directIo && !smbBridge && args.Length != 4)
        {
            Console.Error.WriteLine(Usage);
            return 2;
        }

        try
        {
            if (!OperatingSystem.IsLinux())
                throw new PlatformNotSupportedException("This command requires Linux and FUSE3.");
            var options = MountArguments.Parse(directIo || smbBridge ? args[1..] : args);
            if (smbBridge && Path.GetFileName(options.MountPoint) != "mount")
                throw new ArgumentException("For the SMB3 bridge, use the dedicated session directory's empty mount child.");
            if (!File.Exists("/dev/fuse"))
                throw new IOException("Linux FUSE device /dev/fuse is unavailable.");
            if (Console.IsInputRedirected)
                throw new InvalidOperationException("An interactive terminal is required to enter credentials.");

            var authorization = new MountAuthorizationHandler(
                new HttpClientHandler { AllowAutoRedirect = false }, Console.Error.WriteLine);
            using var http = new HttpClient(authorization)
            {
                BaseAddress = options.Server,
                Timeout = TimeSpan.FromSeconds(15),
            };
            var api = new CistaNasApiClient(http);
            await using var fileSystem = await OpenVolumeAsync(api, options);
            // libfuse runs in the foreground and handles Ctrl+C. Return only after its callbacks
            // stop, then dispose open handles, API transport and in-memory volume keys.
            await using var adapter = new E2eeFuseAdapter(fileSystem, new E2eeFuseMountOptions
            {
                MountPoint = options.MountPoint,
                ReadOnly = true,
                PinOpenFileVersions = true,
            });
            MountArguments.ValidateMountPoint(options.MountPoint);
            Console.Error.WriteLine("Starting the read-only mount. Press Ctrl+C or run fusermount3 -u from another terminal to stop.");
            authorization.BeginMountedRequests();
            if (smbBridge)
                LinuxE2eeFuseMountHost.RunReadOnlySmbBridgeForeground(adapter);
            else
                LinuxE2eeFuseMountHost.RunReadOnlyForeground(adapter, directIo);
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine(ex is DllNotFoundException
                ? "libfuse3 could not be loaded. Install FUSE3 and its library (libfuse3-dev on Debian/Ubuntu)."
                : $"Mount failed: {ex.Message}");
            return 1;
        }
    }

    private static async Task<E2eeFileSystem> OpenVolumeAsync(CistaNasApiClient api, MountArguments options)
    {
        string accountPassword = ReadPassword("Account password: ");
        api.SetToken(await api.LoginAsync(options.Username, accountPassword));
        var volumes = await api.ListVolumesDetailAsync(); // Registers V7 transport before unlocking.
        var volume = volumes.FirstOrDefault(v => StringComparer.Ordinal.Equals(v.Name, options.Volume));
        if (volume is null)
            throw new InvalidOperationException("Volume not found or not accessible.");
        if (volume.EncryptionMode is not ("e2ee" or "group-e2ee" or "group-e2ee-v7"))
            throw new InvalidOperationException("This command currently supports E2EE volumes only.");

        string volumePassword = ReadPassword("Volume password (Enter to use account password): ");
        string sharingPassword = ReadPassword("E2EE sharing password (Enter if not needed): ");
        return await MountService.OpenE2eeFileSystemAsync(options.Volume, api, options.Username,
            volumePassword.Length == 0 ? accountPassword : volumePassword, sharingPassword);
    }

    private static string ReadPassword(string prompt)
    {
        Console.Error.Write(prompt);
        var buffer = new char[1024];
        int length = 0;
        try
        {
            for (;;)
            {
                var key = Console.ReadKey(intercept: true);
                if (key.Key == ConsoleKey.Enter) return new string(buffer, 0, length);
                if (key.Key == ConsoleKey.Backspace)
                {
                    if (length > 0) buffer[--length] = '\0';
                }
                else if (!char.IsControl(key.KeyChar))
                {
                    if (length == buffer.Length) throw new ArgumentException("Password input is too long.");
                    buffer[length++] = key.KeyChar;
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(buffer.AsSpan()));
            Console.Error.WriteLine();
        }
    }
}

internal sealed record MountArguments(Uri Server, string Username, string Volume, string MountPoint)
{
    internal static MountArguments Parse(string[] args)
    {
        if (!Uri.TryCreate(args[0], UriKind.Absolute, out var server)
            || (server.Scheme != Uri.UriSchemeHttps && !(server.Scheme == Uri.UriSchemeHttp && server.IsLoopback))
            || server.UserInfo.Length != 0 || server.Query.Length != 0 || server.Fragment.Length != 0
            || server.AbsolutePath != "/")
            throw new ArgumentException("Use the server's HTTPS origin (HTTP is accepted only for loopback).");
        if (string.IsNullOrWhiteSpace(args[1]) || string.IsNullOrWhiteSpace(args[2]))
            throw new ArgumentException("Username and volume are required.");

        string mountPoint = Path.TrimEndingDirectorySeparator(Path.GetFullPath(args[3]));
        ValidateMountPoint(mountPoint);
        return new MountArguments(server, args[1], args[2], mountPoint);
    }

    internal static void ValidateMountPoint(string mountPoint)
    {
        var directory = new DirectoryInfo(mountPoint);
        if (!directory.Exists || directory.LinkTarget is not null || directory.EnumerateFileSystemInfos().Any())
            throw new ArgumentException("The mount directory must already exist, be empty, and not be a symbolic link.");
    }
}
