using System.Diagnostics;
using System.Text;
using System.Text.Json;
using CistaNAS.FileSystem.Smb;

namespace CistaNAS.Client.Services;

/// <summary>Opt-in mapping for one verified local SMB3 bridge. Never edits global SMB settings.</summary>
internal static class WindowsSmb3BridgeMapper
{
    private const string Host = "127.0.0.1";

    // Request values arrive as data over stdin, never as a command line or
    // script fragment. In particular the per-session SMB password is not logged.
    private const string Script = """
        $ErrorActionPreference = 'Stop'
        $r = [Console]::In.ReadToEnd() | ConvertFrom-Json
        $scope = '127.0.0.1'
        $remote = $r.RemotePath
        $owned = $false
        try {
            if ($r.Remove) {
                $same = @(Get-SmbMapping -LocalPath $r.Drive -ErrorAction SilentlyContinue |
                          Where-Object { $_.RemotePath -eq $remote })
                if ($same.Count -eq 1) {
                    $same[0] | Remove-SmbMapping -Force -UpdateProfile:$false
                }
            } else {
                $available = (Get-Command New-SmbMapping -ErrorAction Stop).Parameters
                foreach ($key in ('TcpPort', 'RequireIntegrity', 'RequirePrivacy', 'Persistent')) {
                    if (!$available.ContainsKey($key)) { throw 'Secure per-drive SMB mapping is not supported.' }
                }
                if ((Get-PSDrive -Name $r.Drive.Substring(0,1) -ErrorAction SilentlyContinue) -or
                    (Get-SmbMapping -LocalPath $r.Drive -ErrorAction SilentlyContinue)) {
                    throw 'Drive letter is already used.'
                }
                if (Get-SmbConnection -ErrorAction Stop | Where-Object { $_.ServerName -eq $scope }) {
                    throw 'A loopback SMB connection already exists.'
                }
                $mapping = @{
                    LocalPath = $r.Drive; RemotePath = $remote; TcpPort = $r.Port; UserName = $r.User
                    Password = $r.Password; RequireIntegrity = $true; RequirePrivacy = $true; Persistent = $false
                }
                New-SmbMapping @mapping | Out-Null
                $owned = $true
                $sessions = @(Get-SmbConnection -ErrorAction Stop |
                    Where-Object { $_.ServerName -eq $scope -and $_.ShareName -eq $r.Share })
                if ($sessions.Count -ne 1 -or $sessions[0].Dialect -notin ('3.0', '3.0.2', '3.1.1') -or
                    -not $sessions[0].Encrypted -or -not $sessions[0].Signed) {
                    throw 'Windows did not confirm a protected SMB3 session.'
                }
            }
            exit 0
        } catch {
            if ($owned) {
                $same = @(Get-SmbMapping -LocalPath $r.Drive -ErrorAction SilentlyContinue |
                          Where-Object { $_.RemotePath -eq $remote })
                if ($same.Count -eq 1) {
                    $same[0] | Remove-SmbMapping -Force -UpdateProfile:$false -ErrorAction SilentlyContinue
                }
            }
            exit 1
        }
        """;

    internal static MappingRequest Plan(Guid volumeId, Guid bridgeVolumeId, Guid bridgeSessionId,
        string driveLetter, int port, string user)
    {
        if (volumeId == Guid.Empty || volumeId != bridgeVolumeId || bridgeSessionId == Guid.Empty)
            throw new ArgumentException("The SMB3 bridge is not bound to the requested volume.");
        ArgumentNullException.ThrowIfNull(driveLetter);
        string drive = driveLetter.TrimEnd('\\');
        if (drive.Length != 2 || !char.IsAsciiLetter(drive[0]) || drive[1] != ':')
            throw new ArgumentException("A drive letter is required.", nameof(driveLetter));
        if (port is < 1024 or > 65535) throw new ArgumentOutOfRangeException(nameof(port));
        ArgumentException.ThrowIfNullOrWhiteSpace(user);
        if (user.Length > 32 || !char.IsAsciiLetterLower(user[0]) ||
            !user.All(c => char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c is '_' or '-') ||
            user is "root" or "guest" or "nobody")
            throw new ArgumentException("A dedicated local SMB identity is required.", nameof(user));
        // A random share name belongs to exactly one controlled bridge session.
        return new(drive.ToUpperInvariant(), Smb3SambaProfile.SessionShare(bridgeSessionId), port, user);
    }

    internal sealed record MappingRequest(string Drive, string Share, int Port, string User)
    {
        public string RemotePath => $@"\\{Host}\{Share}";
    }

    internal static Task MapAsync(MappingRequest request, string sessionPassword)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentException.ThrowIfNullOrWhiteSpace(sessionPassword);
        return RunAsync(request, sessionPassword, remove: false);
    }

    internal static Task RemoveAsync(MappingRequest request) => RunAsync(request, null, remove: true);

    private static async Task RunAsync(MappingRequest request, string? password, bool remove)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!request.Share.StartsWith("cista-", StringComparison.Ordinal)
            || !Guid.TryParseExact(request.Share.AsSpan(6), "N", out var session))
            throw new ArgumentException("The local SMB session identity is invalid.", nameof(request));
        // Revalidate even if another in-process caller constructed a request
        // directly, rather than obtaining it from the verified handshake.
        if (Plan(session, session, session, request.Drive, request.Port, request.User) != request)
            throw new ArgumentException("The local mapping request is not canonical.", nameof(request));
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Windows SMB mapping requires Windows.");
        string shell = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        var start = new ProcessStartInfo(shell)
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
            StandardInputEncoding = new UTF8Encoding(false),
        };
        foreach (var option in new[] { "-NoProfile", "-NonInteractive", "-EncodedCommand",
                     Convert.ToBase64String(Encoding.Unicode.GetBytes(Script)) })
            start.ArgumentList.Add(option);
        using var process = Process.Start(start) ?? throw new IOException("Could not start secure SMB3 mapping.");
        var output = process.StandardOutput.ReadToEndAsync();
        var errors = process.StandardError.ReadToEndAsync();
        // Use only ASCII JSON escapes so native PowerShell's code page cannot
        // corrupt request framing. The credentials never appear in arguments.
        var data = new { request.Drive, request.Share, request.RemotePath, request.Port, request.User,
            Password = password, Remove = remove };
        try { await process.StandardInput.WriteAsync(JsonSerializer.Serialize(data)); }
        finally { process.StandardInput.Close(); }
        await process.WaitForExitAsync();
        await Task.WhenAll(output, errors);
        if (process.ExitCode != 0)
            throw new IOException(remove ? "Could not remove this SMB3 mapping safely."
                : "Windows could not establish and verify the local SMB3 mapping. No weaker fallback was attempted.");
    }
}
