namespace CistaNAS.FileSystem.Smb;

/// <summary>Policy for a dedicated Samba process, never for the system Samba server.</summary>
internal static class Smb3SambaProfile
{
    internal const string MountDirectory = "mount";
    internal const string ShareName = "cistanas";

    internal static string SessionShare(Guid sessionId)
        => sessionId == Guid.Empty ? throw new ArgumentException("A session ID is required.", nameof(sessionId))
            : $"cista-{sessionId:N}";

    internal static string Render(string sessionDirectory, string unixUser, int port, bool readOnly, Guid? sessionId = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sessionDirectory);
        ArgumentException.ThrowIfNullOrWhiteSpace(unixUser);
        if (port is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(port));
        if (unixUser.Length > 32 || !char.IsAsciiLetterLower(unixUser[0]) ||
            !unixUser.All(c => char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c is '_' or '-')
            || unixUser is "root" or "nobody" or "guest")
            throw new ArgumentException("A dedicated non-root local Samba user is required.", nameof(unixUser));

        // Restrict values inserted into smb.conf. In particular Samba expands %
        // substitutions and can interpret the contents of an injected newline.
        var state = sessionDirectory.TrimEnd('/');
        if (state.Length < 2 || state[0] != '/' || state.Split('/').Skip(1).Any(part =>
                part.Length == 0 || part is "." or ".." ||
                !part.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-' or '.')))
            throw new ArgumentException("An absolute, literal Samba session path is required.", nameof(sessionDirectory));

        return FormattableString.Invariant($"""
            [global]
            server role = standalone server
            security = user
            map to guest = Never
            restrict anonymous = 2
            ntlm auth = ntlmv2-only
            interfaces = lo
            hosts allow = 127.0.0.1
            hosts deny = ALL
            bind interfaces only = yes
            smb ports = {port}
            disable netbios = yes
            server min protocol = SMB3_00
            server max protocol = SMB3_11
            server signing = mandatory
            server smb encrypt = required
            load printers = no
            disable spoolss = yes
            allow insecure wide links = no
            passdb backend = tdbsam:{state}/private/passdb.tdb
            private dir = {state}/private
            state directory = {state}/state
            cache directory = {state}/cache
            lock directory = {state}/lock
            pid directory = {state}/run
            ncalrpc dir = {state}/run/ncalrpc
            netbios name = CISTANASQA
            log file = {state}/run/smbd.log
            max log size = 128

            [{(sessionId is Guid id ? SessionShare(id) : ShareName)}]
            path = {state}/{MountDirectory}
            valid users = {unixUser}
            guest ok = no
            server smb encrypt = required
            browseable = yes
            read only = {(readOnly ? "yes" : "no")}
            follow symlinks = no
            wide links = no
            oplocks = no
            level2 oplocks = no
            kernel oplocks = no
            """);
    }
}
