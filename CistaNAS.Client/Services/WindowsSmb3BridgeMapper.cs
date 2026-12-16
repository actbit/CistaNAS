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
                if (Get-SmbMapping -RemotePath $remote -ErrorAction SilentlyContinue) {
                    throw 'This session share is already mapped.'
                }
                $mapping = @{
                    LocalPath = $r.Drive; RemotePath = $remote; TcpPort = $r.Port; UserName = $r.User
                    Password = $r.Password; RequireIntegrity = $true; RequirePrivacy = $true; Persistent = $false
                }
                New-SmbMapping @mapping | Out-Null
                $owned = $true
                $same = @(Get-SmbMapping -LocalPath $r.Drive -ErrorAction Stop |
                          Where-Object { $_.RemotePath -eq $remote })
                if ($same.Count -ne 1) { throw 'Windows did not confirm the session drive mapping.' }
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
        return new(volumeId, bridgeSessionId, drive.ToUpperInvariant(),
            Smb3SambaProfile.SessionShare(bridgeSessionId), port, user);
    }

    internal sealed record MappingRequest(Guid VolumeId, Guid SessionId, string Drive, string Share, int Port, string User)
    {
        public string RemotePath => $@"\\{Host}\{Share}";
    }

    internal sealed record BridgeAttestation(Guid VolumeId, Guid SessionId, string Share, string ClientAddress,
        string Dialect, bool Encrypted, bool Signed);

    // Query only the trusted, locally launched companion on its authenticated
    // control pipe. Get-SmbConnection is not available to all non-admin users.
    internal static async Task MapAsync(MappingRequest request, string sessionPassword,
        Func<MappingRequest, Task<BridgeAttestation>> verifyLocalCompanion)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentException.ThrowIfNullOrWhiteSpace(sessionPassword);
        ArgumentNullException.ThrowIfNull(verifyLocalCompanion);
        await RunAsync(request, sessionPassword, remove: false);
        try
        {
            Verify(request, await verifyLocalCompanion(request));
        }
        catch
        {
            await RemoveAsync(request);
            throw;
        }
    }

    internal static void Verify(MappingRequest request, BridgeAttestation observed)
    {
        ArgumentNullException.ThrowIfNull(observed);
        if (observed.VolumeId != request.VolumeId || observed.SessionId != request.SessionId ||
            !string.Equals(observed.Share, request.Share, StringComparison.Ordinal) ||
            observed.ClientAddress is not ("127.0.0.1" or "::1" or "::ffff:127.0.0.1") ||
            observed.Dialect is not ("SMB3_00" or "SMB3_02" or "SMB3_11") ||
            !observed.Encrypted || !observed.Signed)
            throw new IOException("The trusted local bridge did not attest to the requested protected SMB3 session.");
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
        if (session != request.SessionId ||
            Plan(request.VolumeId, request.VolumeId, session, request.Drive, request.Port, request.User) != request)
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
