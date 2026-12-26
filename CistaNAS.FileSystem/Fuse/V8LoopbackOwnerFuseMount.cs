using System.Net;
using System.Net.Sockets;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.FileSystem.Fuse;

/// <summary>Explicit foreground Linux owner mount against a configured loopback
/// V8 test/development server. No implicit legacy fallback, no automatic login,
/// and ordinary read-only semantics unless bounded writes are expressly selected.</summary>
public static class V8LoopbackOwnerFuseMount
{
    public static async Task RunAsync(Uri origin, string accessToken, Guid deploymentId, Guid volumeId,
        string independentlyConfirmedOwnerFingerprint, string privateEmptyMountPoint, bool writable,
        Func<CancellationToken, ValueTask<byte[]>> readOwnedVolumePassword,
        Func<CancellationToken, ValueTask<byte[]>>? readOwnedCommunicationPassword = null,
        bool useLoopbackHostname = false, bool useNormalReadOnly = false, bool useNormalResolvedWriter = false)
    {
        if (useNormalReadOnly || useNormalResolvedWriter) ValidateNormalReadOrigin(origin);
        else ValidateOrigin(origin, useLoopbackHostname);
        if (useNormalResolvedWriter && (!writable || useNormalReadOnly || useLoopbackHostname))
            throw new ArgumentException("The normal resolved writer requires its explicit writable HTTPS mode.");
        if (useNormalReadOnly && (writable || useLoopbackHostname)) throw new ArgumentException("Normal V8 read mode is explicitly read-only.");
        if (useLoopbackHostname && writable)
            throw new ArgumentException("The loopback hostname mode is read-only.");
        if (!OperatingSystem.IsLinux() || !File.Exists("/dev/fuse"))
            throw new PlatformNotSupportedException("V8 loopback owner mounting requires Linux and FUSE3.");
        if (deploymentId == Guid.Empty || volumeId == Guid.Empty
            || independentlyConfirmedOwnerFingerprint is not { Length: 64 }
            || !independentlyConfirmedOwnerFingerprint.All(Uri.IsHexDigit)
            || writable && readOwnedCommunicationPassword is null)
            throw new ArgumentException("The exact deployment, volume and independently confirmed owner fingerprint are required.");
        using var login = new CancellationTokenSource();
        using var client = new CistaNasV8SigningIdentityClient(origin, accessToken,
            useLoopbackHostname ? CreateLoopbackHostnameHandler(origin)
                : new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false, UseProxy = false });
        var own = await client.GetOwnAsync(login.Token) ?? throw new NotSupportedException("V8 owner identity is unavailable.");
        var pin = new V8SlotSignerPin(own.UserId, independentlyConfirmedOwnerFingerprint.ToUpperInvariant());
        var owner = client.BindOwnerVolumes(own, deploymentId, pin);
        if (useNormalReadOnly) await client.ConfirmNormalReadModeAsync(owner, login.Token);
        if (useNormalResolvedWriter) await client.ConfirmNormalResolvedWriterModeAsync(owner, login.Token);
        if (client.IsVerifiedNormalWriterSession && writable && !useNormalResolvedWriter)
            throw new NotSupportedException("Select the explicit normal resolved writer mode, not the private mount.");
        var card = own.Enrollment?.Card ?? throw new NotSupportedException("The V8 owner is not enrolled.");
        var volume = await client.ReadOwnOwnerVolumeAsync(owner, volumeId, login.Token)
            ?? throw new NotSupportedException("The exact V8 owner volume is unavailable.");
        // Only an explicitly writable numeric-loopback mount probes the
        // configured private volume or exact-file writer. The mount verifies
        // each signed namespace/previous generation; read-only never probes it.
        bool resolved = writable && (client.IsVerifiedNormalLocalWriterSession || useNormalResolvedWriter);
        if (resolved && !await client.IsOwnerVolumeManagementAvailableAsync(own, login.Token))
            throw new InvalidDataException("The verified writer capability is unavailable.");
        bool volumeDifferential = writable && await client.IsPrivateVolumeDifferentialAvailableAsync(owner, volumeId, login.Token, resolvedScope: resolved);
        if (resolved && !volumeDifferential) throw new NotSupportedException("The resolved writer is unavailable; no private fallback is permitted.");
        var differentialTarget = writable && !volumeDifferential
            ? await client.ReadPrivateDifferentialCapabilityAsync(owner, volumeId, login.Token) : null;
        var knownLengthTarget = differentialTarget ?? (writable && !volumeDifferential
            ? await client.ReadPrivateNamedSequentialCapabilityAsync(owner, volumeId, login.Token)
            : null);
        bool nestedDirectories = volumeDifferential && await client.IsNamedOwnerNestedDirectoryAvailableAsync(owner, login.Token);
        bool nestedFiles = volumeDifferential && await client.IsNamedOwnerNestedSaveAvailableAsync(owner, login.Token);
        await using var mount = await V8FuseVerifiedOwnerMount.OpenAsync(privateEmptyMountPoint,
            confirmedPrivateDirectIo: true, client, owner, volume, card, readOwnedVolumePassword,
            readOwnedCommunicationPassword ?? (_ => throw new UnauthorizedAccessException("The V8 owner mount is read-only.")),
            login.Token, readOnly: !writable, knownLengthTarget: knownLengthTarget,
            allowRootCreate: volumeDifferential && await client.IsNamedOwnerRootSaveAvailableAsync(owner, login.Token),
            allowRootMkdir: nestedDirectories, allowNestedMkdir: nestedDirectories, allowNestedFileCreate: nestedFiles,
            allowFileMove: volumeDifferential && await client.IsOwnerFileMoveAvailableAsync(owner, login.Token),
            allowFileUnlink: volumeDifferential && await client.IsOwnerFileUnlinkAvailableAsync(owner, login.Token),
            allowDirectoryMutation: volumeDifferential && await client.IsOwnerDirectoryMutationAvailableAsync(owner, login.Token),
            allowFileReplace: volumeDifferential && await client.IsOwnerFileReplaceAvailableAsync(owner, login.Token),
            allowBoundedRandomReplacement: differentialTarget is not null || volumeDifferential,
            allowPrivateDifferentialReplacement: differentialTarget is not null || volumeDifferential,
            allowVolumeDifferentialReplacement: volumeDifferential, allowInitialOverlayCreate: resolved, resolvedStreams: resolved);
        try { LinuxE2eeFuseMountHost.RunV8OwnerForeground(mount.Projection); }
        finally { login.Cancel(); }
    }

    public static void ValidateNormalReadOrigin(Uri origin)
    {
        if (origin is null || !origin.IsAbsoluteUri || origin.Scheme != Uri.UriSchemeHttps
            || origin.Host.Length == 0 || origin.VersionedPathIsNotRoot())
            throw new ArgumentException("The normal V8 read mount requires an exact HTTPS origin.");
    }

    public static void ValidateOrigin(Uri origin, bool useLoopbackHostname = false)
    {
        if (origin is null || !origin.IsAbsoluteUri || origin.Scheme != Uri.UriSchemeHttps
            || origin.VersionedPathIsNotRoot()
            || (useLoopbackHostname
                ? !string.Equals(origin.IdnHost, "localhost", StringComparison.OrdinalIgnoreCase)
                : !IPAddress.TryParse(origin.DnsSafeHost, out IPAddress? address) || !IPAddress.IsLoopback(address)))
            throw new ArgumentException(useLoopbackHostname
                ? "V8 owner hostname mode requires exactly a localhost HTTPS origin."
                : "V8 owner mount mode requires a numeric loopback HTTPS origin.");
    }

    public static HttpMessageHandler CreateLoopbackHostnameHandler(Uri origin)
    {
        ValidateOrigin(origin, useLoopbackHostname: true);
        return new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            UseProxy = false,
            // Pin only the network destination to the local listener. The HTTP
            // request retains localhost so .NET performs ordinary TLS SAN validation.
            ConnectCallback = async (context, ct) =>
            {
                if (!string.Equals(context.DnsEndPoint.Host, "localhost", StringComparison.OrdinalIgnoreCase)
                    || context.DnsEndPoint.Port != origin.Port)
                    throw new HttpRequestException("The destination changed from the confirmed loopback origin.");
                var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                try
                {
                    await socket.ConnectAsync(new IPEndPoint(IPAddress.Loopback, origin.Port), ct);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            },
        };
    }

    private static bool VersionedPathIsNotRoot(this Uri origin) => origin.AbsolutePath != "/"
        || origin.UserInfo.Length != 0 || origin.Query.Length != 0 || origin.Fragment.Length != 0;
}
