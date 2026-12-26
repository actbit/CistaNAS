using System.Globalization;
using System.Security.Cryptography;
using System.Runtime.InteropServices;
using System.Text;
using CistaNAS.Client.Api;
using CistaNAS.Client.Services;
using CistaNAS.FileSystem;
using CistaNAS.FileSystem.Fuse;

namespace CistaNAS.Fuse;

internal static class Program
{
    private const string Usage = "Usage: cistanas-fuse [--direct-io | --read-write | --ordinary-read-write] <server-url> <username> <volume> <empty-mount-directory>";

    private const string V8Usage = "Usage: cistanas-fuse --v8-owner | --v8-owner-read-write | --v8-owner-loopback-hostname | --v8-owner-normal-read-only | --v8-owner-normal-read-write <https-origin> <username> <deployment-guid> <volume-guid> <owner-fingerprint> <empty-private-mount-directory>";

    public static async Task<int> Main(string[] args)
    {
        if (args is ["--help"] or ["-h"])
        {
            Console.WriteLine(Usage);
            Console.WriteLine(V8Usage);
            Console.WriteLine("V8 owner modes are explicit. Private modes are HTTPS loopback only; normal modes require the matching authenticated server capability.");
            Console.WriteLine("Linux FUSE3; read-only by default. Passwords are prompted without echo.");
            Console.WriteLine("--direct-io bypasses the Linux page cache but may prevent shared mmap.");
            Console.WriteLine("--read-write enables private E2EE file writes with direct I/O.");
            Console.WriteLine("--ordinary-read-write enables bounded atomic writes on ordinary volumes.");
            Console.WriteLine($"Writable request timeout: {FuseRequestTimeout.DefaultWritableSeconds}s; set {FuseRequestTimeout.WritableEnvironmentVariable} to 15–120 seconds to override.");
            return 0;
        }

        bool v8 = args.Length > 0 && args[0] is "--v8-owner" or "--v8-owner-read-write" or "--v8-owner-loopback-hostname" or "--v8-owner-normal-read-only" or "--v8-owner-normal-read-write";
        bool directIo = args is ["--direct-io", _, _, _, _];
        bool readWrite = args is ["--read-write", _, _, _, _];
        bool ordinaryWrite = args is ["--ordinary-read-write", _, _, _, _];
        if (v8 ? args.Length != 7 : !directIo && !readWrite && !ordinaryWrite && args.Length != 4)
        {
            Console.Error.WriteLine(v8 ? V8Usage : Usage);
            return 2;
        }

        try
        {
            if (!OperatingSystem.IsLinux())
                throw new PlatformNotSupportedException("This command requires Linux and FUSE3.");
            if (!File.Exists("/dev/fuse"))
                throw new IOException("Linux FUSE device /dev/fuse is unavailable.");
            if (Console.IsInputRedirected)
                throw new InvalidOperationException("An interactive terminal is required to enter credentials.");
            if (v8) return await RunLoopbackV8OwnerAsync(args);
            var options = MountArguments.Parse(directIo || readWrite || ordinaryWrite ? args[1..] : args);

            var authorization = new MountAuthorizationHandler(
                new HttpClientHandler { AllowAutoRedirect = false }, Console.Error.WriteLine);
            using var http = new HttpClient(authorization)
            {
                BaseAddress = options.Server,
                Timeout = FuseRequestTimeout.ForMount(readWrite || ordinaryWrite,
                    Environment.GetEnvironmentVariable(FuseRequestTimeout.WritableEnvironmentVariable)),
            };
            var api = new CistaNasApiClient(http);
            if (ordinaryWrite)
            {
                string password = ReadPassword("Account password: ");
                api.SetToken(await api.LoginAsync(options.Username, password));
                var volumes = await api.ListVolumesDetailAsync();
                var ordinary = volumes.FirstOrDefault(v => StringComparer.Ordinal.Equals(v.Name, options.Volume));
                if (ordinary is null || ordinary.EncryptionMode is not ("server" or "none"))
                    throw new InvalidOperationException("This mode is for ordinary (server-encrypted or unencrypted) volumes.");
                if (!ordinary.IsMounted)
                {
                    string volumePassword = ordinary.Encrypted
                        ? ReadPassword("Volume password (Enter to use account password): ") : "";
                    await api.MountVolumeAsync(options.Volume,
                        ordinary.Encrypted && volumePassword.Length == 0 ? password : volumePassword);
                }
                MountArguments.ValidateMountPoint(options.MountPoint);
                await using var ordinaryFs = new OrdinaryFuseAdapter(api, options.Volume, options.MountPoint);
                authorization.BeginMountedRequests();
                Console.Error.WriteLine("Starting the bounded ordinary writable mount. Close files before unmounting.");
                LinuxE2eeFuseMountHost.RunWritableForeground(ordinaryFs);
                return 0;
            }
            await using var fileSystem = await OpenVolumeAsync(api, options);
            // libfuse runs in the foreground and handles Ctrl+C. Return only after its callbacks
            // stop, then dispose open handles, API transport and in-memory volume keys.
            await using var adapter = new E2eeFuseAdapter(fileSystem, new E2eeFuseMountOptions
            {
                MountPoint = options.MountPoint,
                ReadOnly = !readWrite,
                PinOpenFileVersions = !readWrite,
                CommitOnRelease = !readWrite,
            });
            MountArguments.ValidateMountPoint(options.MountPoint);
            Console.Error.WriteLine(readWrite
                ? "Starting the writable mount. Close files before running fusermount3 -u."
                : "Starting the read-only mount. Press Ctrl+C or run fusermount3 -u from another terminal to stop.");
            authorization.BeginMountedRequests();
            if (readWrite)
                LinuxE2eeFuseMountHost.RunWritableForeground(adapter);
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

    private static async Task<int> RunLoopbackV8OwnerAsync(string[] args)
    {
        if (!Uri.TryCreate(args[1], UriKind.Absolute, out Uri? origin) || string.IsNullOrWhiteSpace(args[2])
            || !Guid.TryParseExact(args[3], "D", out Guid deployment) || deployment == Guid.Empty
            || !Guid.TryParseExact(args[4], "D", out Guid volume) || volume == Guid.Empty
            || args[5].Length != 64 || !args[5].All(Uri.IsHexDigit))
            throw new ArgumentException(V8Usage);
        bool namedLoopback = args[0] == "--v8-owner-loopback-hostname";
        bool normalReadOnly = args[0] == "--v8-owner-normal-read-only";
        bool normalWrite = args[0] == "--v8-owner-normal-read-write";
        if (normalReadOnly || normalWrite) V8LoopbackOwnerFuseMount.ValidateNormalReadOrigin(origin);
        else V8LoopbackOwnerFuseMount.ValidateOrigin(origin, namedLoopback);
        if (!Path.IsPathFullyQualified(args[6])) throw new ArgumentException("The V8 mount directory must be absolute.");
        string path = Path.GetFullPath(args[6]);
        MountArguments.ValidateMountPoint(path);
        var directory = new DirectoryInfo(path);
        if (directory.LinkTarget is not null || (directory.UnixFileMode
            & (UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
                | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute)) != 0)
            throw new ArgumentException("A private, empty, non-symlink V8 mount directory is required.");
        bool writable = args[0] == "--v8-owner-read-write" || normalWrite;
        using var http = new HttpClient(namedLoopback ? V8LoopbackOwnerFuseMount.CreateLoopbackHostnameHandler(origin)
            : new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false, UseProxy = false })
        {
            BaseAddress = origin,
            Timeout = TimeSpan.FromSeconds(30),
        };
        var api = new CistaNasApiClient(http);
        string token = await api.LoginAsync(args[2], ReadPassword("Account password: "));
        MountArguments.ValidateMountPoint(path);
        ConfigureV8LinuxFuseRuntime();
        await V8LoopbackOwnerFuseMount.RunAsync(origin, token, deployment, volume, args[5], path, writable,
            ct => PromptBytes("V8 volume password: ", ct),
            writable ? ct => PromptBytes("V8 communication password: ", ct) : null, useLoopbackHostname: namedLoopback, useNormalReadOnly: normalReadOnly, useNormalResolvedWriter: normalWrite);
        return 0;
    }

    private static void ConfigureV8LinuxFuseRuntime()
    {
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException("V8 owner mounting requires Linux.");
        // This process explicitly selected V8. Do not change the legacy mount loader.
        NativeLibrary.SetDllImportResolver(typeof(FuseDotNet.FuseService).Assembly, (name, _, _) =>
        {
            if (!string.Equals(name, "fuse3", StringComparison.Ordinal)) return IntPtr.Zero;
            string? multiarch = RuntimeInformation.ProcessArchitecture switch
            {
                Architecture.X64 => "x86_64-linux-gnu",
                Architecture.Arm64 => "aarch64-linux-gnu",
                Architecture.X86 => "i386-linux-gnu",
                Architecture.Arm => "arm-linux-gnueabihf",
                _ => null,
            };
            // Use only absolute standard OS library paths. Never consult the current directory,
            // application directory, environment search lists, user paths or alternate ABI names.
            string[] locations = multiarch is null
                ? ["/usr/lib64/libfuse3.so.3", "/lib64/libfuse3.so.3", "/usr/lib/libfuse3.so.3", "/lib/libfuse3.so.3"]
                : [$"/usr/lib/{multiarch}/libfuse3.so.3", $"/lib/{multiarch}/libfuse3.so.3",
                    "/usr/lib64/libfuse3.so.3", "/lib64/libfuse3.so.3", "/usr/lib/libfuse3.so.3", "/lib/libfuse3.so.3"];
            foreach (string path in locations)
            {
                if (!NativeLibrary.TryLoad(path, out IntPtr library)) continue;
                if (NativeLibrary.TryGetExport(library, "fuse_main_real", out _)) return library;
                NativeLibrary.Free(library);
            }
            throw new DllNotFoundException("The system FUSE3 runtime ABI (libfuse3.so.3) is unavailable.");
        });
    }

    private static ValueTask<byte[]> PromptBytes(string label, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        byte[] bytes = ReadSecret(label, static chars =>
        {
            byte[] result = new byte[Encoding.UTF8.GetByteCount(chars)];
            Encoding.UTF8.GetBytes(chars, result);
            return result;
        });
        if (ct.IsCancellationRequested)
        {
            CryptographicOperations.ZeroMemory(bytes);
            ct.ThrowIfCancellationRequested();
        }
        return ValueTask.FromResult(bytes);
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

    private static string ReadPassword(string prompt) => ReadSecret(prompt, static chars => new string(chars));

    private delegate T SecretConsumer<T>(ReadOnlySpan<char> characters);

    private static T ReadSecret<T>(string prompt, SecretConsumer<T> consume)
    {
        Console.Error.Write(prompt);
        var buffer = new char[1024];
        int length = 0;
        try
        {
            for (;;)
            {
                var key = Console.ReadKey(intercept: true);
                if (key.Key == ConsoleKey.Enter) return consume(buffer.AsSpan(0, length));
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

internal static class FuseRequestTimeout
{
    internal const string WritableEnvironmentVariable = "CISTANAS_FUSE_WRITE_TIMEOUT_SECONDS";
    internal const int DefaultWritableSeconds = 60;

    internal static TimeSpan ForMount(bool writable, string? writableOverride)
    {
        if (!writable) return TimeSpan.FromSeconds(15);
        if (string.IsNullOrEmpty(writableOverride)) return TimeSpan.FromSeconds(DefaultWritableSeconds);
        if (!int.TryParse(writableOverride, NumberStyles.None, CultureInfo.InvariantCulture, out int seconds)
            || seconds is < 15 or > 120)
            throw new ArgumentException($"{WritableEnvironmentVariable} must be a whole number from 15 to 120.");
        return TimeSpan.FromSeconds(seconds);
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
