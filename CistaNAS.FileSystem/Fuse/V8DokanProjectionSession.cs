using System.Security.Cryptography;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.FileSystem.Fuse;

/// <summary>Windows-only shared V8 file-projection session for the future Dokan
/// callback bridge. The temporary directory is an empty private workspace
/// identity, not a mounted drive or a plaintext/cache location. No native
/// drive is started by this class; the caller must supply a qualified adapter.</summary>
internal sealed class V8DokanProjectionSession : IAsyncDisposable
{
    private readonly V8FuseVerifiedOwnerMount mount;
    private readonly CistaNasV8SigningIdentityClient client;
    private readonly V8OwnerVolumesSession owner;
    private readonly Guid volumeId;
    private readonly DirectoryInfo emptyWorkspace;
    private readonly byte[] communication;
    private readonly byte[] volumeSecret;
    private readonly CancellationTokenSource lifetime;
    private readonly CancellationTokenRegistration wipeOnLogout;
    private int _disposed;
    private V8DokanProjectionSession(V8FuseVerifiedOwnerMount mount, DirectoryInfo emptyWorkspace, byte[] communication,
        byte[] volumeSecret, CancellationTokenSource lifetime, CistaNasV8SigningIdentityClient client,
        V8OwnerVolumesSession owner, Guid volumeId)
    {
        this.client = client; this.owner = owner; this.volumeId = volumeId;
        this.mount = mount; this.emptyWorkspace = emptyWorkspace; this.communication = communication; this.volumeSecret = volumeSecret; this.lifetime = lifetime;
        wipeOnLogout = lifetime.Token.Register(() =>
        {
            CryptographicOperations.ZeroMemory(this.communication);
            CryptographicOperations.ZeroMemory(this.volumeSecret);
        });
    }
    internal V8FuseNamedProjection Projection => mount.Projection;
    internal CancellationToken Lifetime => lifetime.Token;
    internal Task<V8OwnerWriterInitialCapacity?> ReadInitialCapacityAsync(CancellationToken ct)
        => client.ReadNormalWriterInitialCapacityAsync(owner, volumeId, ct);

    internal static async Task<V8DokanProjectionSession> OpenAsync(CistaNasV8SigningIdentityClient client,
        V8OwnSigningIdentity identity, V8OwnerVolumesSession owner, V8OwnOwnerVolume volume, V8ContactIdentityCard card,
        ReadOnlyMemory<byte> volumePassword, ReadOnlyMemory<byte> communicationPassword, CancellationToken login, CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows() || !login.CanBeCanceled || volumePassword.IsEmpty || communicationPassword.IsEmpty
            || !client.IsVerifiedNormalWriterSession && !client.IsVerifiedNormalLocalWriterSession)
            throw new NotSupportedException("The writable Dokan projection requires Windows and an explicit verified normal writer login.");
        using var starting = CancellationTokenSource.CreateLinkedTokenSource(login, ct);
        var stop = starting.Token;
        await client.ConfirmNormalResolvedWriterModeAsync(owner, stop);
        if (identity.UserId != owner.OwnerId || !await client.IsOwnerVolumeManagementAvailableAsync(identity, stop)
            || !await client.IsPrivateVolumeDifferentialAvailableAsync(owner, volume.Scope.VolumeId, stop, resolvedScope: true)
            || !await client.IsNamedOwnerRootSaveAvailableAsync(owner, stop)
            || !await client.IsNamedOwnerNestedSaveAvailableAsync(owner, stop)
            || !await client.IsNamedOwnerNestedDirectoryAvailableAsync(owner, stop)
            || !await client.IsOwnerFileMoveAvailableAsync(owner, stop)
            || !await client.IsOwnerFileUnlinkAvailableAsync(owner, stop)
            || !await client.IsOwnerFileReplaceAvailableAsync(owner, stop)
            || !await client.IsOwnerDirectoryMutationAvailableAsync(owner, stop))
            throw new NotSupportedException("The complete exact signed owner filesystem capability is unavailable; no fallback.");
        var workspace = Directory.CreateTempSubdirectory("cistanas-v8-dokan-");
        var lifetime = CancellationTokenSource.CreateLinkedTokenSource(login);
        byte[] secret = communicationPassword.ToArray(), password = volumePassword.ToArray();
        try
        {
            var mount = await V8FuseVerifiedOwnerMount.OpenAsync(workspace.FullName, true, client, owner, volume, card,
                token => { token.ThrowIfCancellationRequested(); lifetime.Token.ThrowIfCancellationRequested(); return ValueTask.FromResult(password.ToArray()); },
                token => { token.ThrowIfCancellationRequested(); lifetime.Token.ThrowIfCancellationRequested(); return ValueTask.FromResult(secret.ToArray()); },
                lifetime.Token, stop, readOnly: false, platform: E2eeFusePlatform.WindowsDokan,
                allowRootCreate: true, allowRootMkdir: true, allowNestedMkdir: true, allowNestedFileCreate: true,
                allowFileMove: true, allowFileUnlink: true, allowDirectoryMutation: true, allowFileReplace: true,
                allowBoundedRandomReplacement: true, allowPrivateDifferentialReplacement: true,
                allowVolumeDifferentialReplacement: true, allowInitialOverlayCreate: true, resolvedStreams: true);
            return new(mount, workspace, secret, password, lifetime, client, owner, volume.Scope.VolumeId);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(secret);
            CryptographicOperations.ZeroMemory(password);
            lifetime.Dispose();
            workspace.Delete(recursive: false);
            throw;
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        // Do not publish a failed/unsent draft merely because the native drive
        // was detached: only confirmed flush/close callbacks publish.
        try { lifetime.Cancel(); await mount.DisposeAsync(); }
        finally
        {
            wipeOnLogout.Dispose();
            CryptographicOperations.ZeroMemory(communication);
            CryptographicOperations.ZeroMemory(volumeSecret);
            lifetime.Dispose();
            emptyWorkspace.Delete(recursive: false);
        }
    }
}
