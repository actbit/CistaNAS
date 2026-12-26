using System.Runtime.InteropServices;
using System.Security.Cryptography;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto.V8;
using Microsoft.Win32.SafeHandles;

namespace CistaNAS.FileSystem.Fuse;

// Explicit qualified Linux-x64 libfuse 3.14 desktop sessions. The read-only export remains separate from the verified writer.
internal static class V8LinuxPackagedReadOnlySession
{
    private static string PackagedBridgePath => Path.Combine(AppContext.BaseDirectory, "runtimes", "linux-x64", "native",
        "v8-fuse314-linux-x64.so");

    internal static bool HasQualifiedPackagedBridge
        => OperatingSystem.IsLinux() && RuntimeInformation.ProcessArchitecture == Architecture.X64
            && new FileInfo(PackagedBridgePath) is { Exists: true, LinkTarget: null };

    internal static async Task RunAsync(string mountPoint, Uri exactLocalOrigin, string accessToken,
        Guid deployment, Guid volumeId, V8SlotSignerPin pinnedOwner,
        Func<CancellationToken, ValueTask<byte[]>> promptVolumePassword, CancellationToken loginLifetime,
        Func<CancellationToken, Task> mounted, CancellationToken stop = default,
        Action? attachedObservation = null, bool useNormalReadOnly = false)
    {
        if (!OperatingSystem.IsLinux() || RuntimeInformation.ProcessArchitecture != Architecture.X64
            || !loginLifetime.CanBeCanceled)
            throw new PlatformNotSupportedException("Packaged V8 managed mount requires Linux-x64 and a live login.");
        if (useNormalReadOnly) V8LoopbackOwnerFuseMount.ValidateNormalReadOrigin(exactLocalOrigin);
        else V8LoopbackOwnerFuseMount.ValidateOrigin(exactLocalOrigin, useLoopbackHostname: true);
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(loginLifetime, stop);
        lifetime.Token.ThrowIfCancellationRequested();
        string bridge = PackagedBridgePath;
        var artifact = new FileInfo(bridge);
        if (!artifact.Exists || artifact.LinkTarget is not null)
            throw new PlatformNotSupportedException("Qualified packaged libfuse 3.14 bridge is unavailable.");
        // Own the transport here; normal read-only uses ordinary TLS, private mode remains loopback-only.
        // TLS continues to validate localhost using the platform's existing trust.
        using var client = new CistaNasV8SigningIdentityClient(exactLocalOrigin, accessToken,
            useNormalReadOnly ? new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false, UseProxy = false }
                : V8LoopbackOwnerFuseMount.CreateLoopbackHostnameHandler(exactLocalOrigin));
        var own = await client.GetOwnAsync(lifetime.Token).ConfigureAwait(false)
            ?? throw new NotSupportedException("V8 owner signing identity is unavailable.");
        var owner = client.BindOwnerVolumes(own, deployment, pinnedOwner);
        if (useNormalReadOnly) await client.ConfirmNormalReadModeAsync(owner, lifetime.Token);
        var card = own.Enrollment?.Card ?? throw new NotSupportedException("V8 owner signing identity is unenrolled.");
        var volume = await client.ReadOwnOwnerVolumeAsync(owner, volumeId, lifetime.Token).ConfigureAwait(false)
            ?? throw new NotSupportedException("The selected V8 owner volume is unavailable.");
        await using var verified = await V8FuseVerifiedOwnerMount.OpenAsync(mountPoint, true, client, owner,
            volume, card, promptVolumePassword, _ => throw new UnauthorizedAccessException(),
            lifetime.Token, readOnly: true).ConfigureAwait(false);
        await RunNativeAsync(verified.Projection, bridge, mountPoint, lifetime, mounted,
            attachedObservation, writable: false).ConfigureAwait(false);
    }

    internal static bool HasQualifiedPackagedWriterBridge
    {
        get
        {
            if (!HasQualifiedPackagedBridge || !NativeLibrary.TryLoad(PackagedBridgePath, out nint library)) return false;
            try { return NativeLibrary.TryGetExport(library, "cistanas_fuse_rw_session_314", out _); }
            finally { NativeLibrary.Free(library); }
        }
    }

    internal static async Task RunNormalWriterAsync(string mountPoint, Uri origin, string accessToken,
        Guid deployment, Guid volumeId, V8SlotSignerPin pinnedOwner,
        Func<CancellationToken, ValueTask<byte[]>> promptVolumePassword,
        Func<CancellationToken, ValueTask<byte[]>> promptCommunicationPassword,
        CancellationToken loginLifetime, Func<CancellationToken, Task> mounted,
        CancellationToken stop = default, Action? attachedObservation = null)
    {
        if (!HasQualifiedPackagedWriterBridge || !loginLifetime.CanBeCanceled)
            throw new PlatformNotSupportedException("Qualified packaged writable FUSE bridge and live login required.");
        V8LoopbackOwnerFuseMount.ValidateNormalReadOrigin(origin);
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(loginLifetime, stop);
        var token = lifetime.Token;
        token.ThrowIfCancellationRequested();
        using var client = new CistaNasV8SigningIdentityClient(origin, accessToken,
            new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false, UseProxy = false });
        var own = await client.GetOwnAsync(token).ConfigureAwait(false)
            ?? throw new NotSupportedException("V8 owner signing identity unavailable.");
        var owner = client.BindOwnerVolumes(own, deployment, pinnedOwner);
        await client.ConfirmNormalResolvedWriterModeAsync(owner, token).ConfigureAwait(false);
        var card = own.Enrollment?.Card ?? throw new NotSupportedException("V8 owner signing identity unenrolled.");
        var volume = await client.ReadOwnOwnerVolumeAsync(owner, volumeId, token).ConfigureAwait(false)
            ?? throw new NotSupportedException("Selected V8 owner volume unavailable.");
        if (!await client.IsOwnerVolumeManagementAvailableAsync(own, token)
            || !await client.IsPrivateVolumeDifferentialAvailableAsync(owner, volumeId, token, resolvedScope: true)
            || !await client.IsNamedOwnerRootSaveAvailableAsync(owner, token)
            || !await client.IsNamedOwnerNestedSaveAvailableAsync(owner, token)
            || !await client.IsNamedOwnerNestedDirectoryAvailableAsync(owner, token)
            || !await client.IsOwnerFileMoveAvailableAsync(owner, token)
            || !await client.IsOwnerFileUnlinkAvailableAsync(owner, token)
            || !await client.IsOwnerFileReplaceAvailableAsync(owner, token)
            || !await client.IsOwnerDirectoryMutationAvailableAsync(owner, token))
            throw new NotSupportedException("Complete signed owner write capability unavailable; no fallback.");
        byte[] volumeSecret = [], communication = [];
        try
        {
            volumeSecret = await promptVolumePassword(token).ConfigureAwait(false);
            communication = await promptCommunicationPassword(token).ConfigureAwait(false);
            if (volumeSecret.Length == 0 || communication.Length == 0)
                throw new ArgumentException("Both manual V8 unlock passwords are required.");
            using var wipe = token.Register(() =>
            {
                CryptographicOperations.ZeroMemory(volumeSecret);
                CryptographicOperations.ZeroMemory(communication);
            });
            await using var verified = await V8FuseVerifiedOwnerMount.OpenAsync(mountPoint, true, client, owner, volume, card,
                ct => { ct.ThrowIfCancellationRequested(); token.ThrowIfCancellationRequested(); return ValueTask.FromResult(volumeSecret.ToArray()); },
                ct => { ct.ThrowIfCancellationRequested(); token.ThrowIfCancellationRequested(); return ValueTask.FromResult(communication.ToArray()); },
                token, token, readOnly: false, allowRootCreate: true, allowRootMkdir: true, allowNestedMkdir: true,
                allowNestedFileCreate: true, allowFileMove: true, allowFileUnlink: true, allowDirectoryMutation: true,
                allowFileReplace: true, allowBoundedRandomReplacement: true, allowPrivateDifferentialReplacement: true,
                allowVolumeDifferentialReplacement: true, allowInitialOverlayCreate: true, resolvedStreams: true).ConfigureAwait(false);
            await RunNativeAsync(verified.Projection, PackagedBridgePath, mountPoint, lifetime, mounted,
                attachedObservation, writable: true).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(volumeSecret);
            CryptographicOperations.ZeroMemory(communication);
        }
    }

    private static async Task RunNativeAsync(V8FuseNamedProjection projection, string bridge, string mountPoint,
        CancellationTokenSource lifetime, Func<CancellationToken, Task> mounted, Action? attachedObservation, bool writable)
    {
        if (projection.Options.ReadOnly == writable || projection.Options.AllowOther
            || projection.Options.Platform != E2eeFusePlatform.LinuxFuse3)
            throw new ArgumentException("Exact verified Linux projection mode required.");
        using var operations = new LinuxE2eeFuseOperations(projection, directIo: true);
        using var wake = new SafeFileHandle((nint)EventFd(0, 0x80800), ownsHandle: true);
        if (wake.IsInvalid) throw new IOException("Could not allocate the native V8 wake event.");
        int fd = (int)wake.DangerousGetHandle();
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        void Wake()
        {
            if (WakeFd(fd, 1) != 0) throw new IOException("Could not signal the native V8 session.");
        }
        using var cancel = lifetime.Token.Register(Wake);
        var worker = Task.Factory.StartNew(() => writable
            ? global::FuseDotNet.Fuse.RunHeaderDerivedWritable(operations, bridge, mountPoint, fd, () => ready.TrySetResult())
            : global::FuseDotNet.Fuse.RunHeaderDerivedReadOnly(operations, bridge, mountPoint, fd, () => ready.TrySetResult()), CancellationToken.None,
            TaskCreationOptions.LongRunning, TaskScheduler.Default);
        try
        {
            await Task.WhenAny(ready.Task, worker).WaitAsync(lifetime.Token).ConfigureAwait(false);
            if (!ready.Task.IsCompleted)
                throw new IOException("The native V8 session ended before attach.");
            // Observation is managed-side only; no exception can cross the native callback.
            attachedObservation?.Invoke();
            lifetime.Token.ThrowIfCancellationRequested();
            await ObserveMountedAsync(worker, mounted, lifetime).ConfigureAwait(false);
        }
        finally
        {
            // Even cancellation during native attach does not return before the owner has
            // finished unmount/destroy. Never dispose the callback table or wake fd early.
            if (!worker.IsCompleted) Wake();
            if (await worker.ConfigureAwait(false) != 0)
                throw new IOException("The qualified V8 native session did not exit normally.");
        }
    }

    // An external unmount or native-loop failure can end the worker without cancelling the
    // login or UI request. Stop the managed mount consumer before releasing native resources.
    internal static async Task ObserveMountedAsync(Task<int> worker, Func<CancellationToken, Task> mounted,
        CancellationTokenSource lifetime)
    {
        lifetime.Token.ThrowIfCancellationRequested();
        if (worker.IsCompleted)
            throw new IOException("The native V8 session ended before application use.");

        Task consumer = mounted(lifetime.Token);
        if (await Task.WhenAny(consumer, worker).ConfigureAwait(false) == worker && !consumer.IsCompleted)
        {
            bool expectedStop = lifetime.IsCancellationRequested;
            lifetime.Cancel();
            try { await consumer.ConfigureAwait(false); }
            catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { }
            if (!expectedStop)
                throw new IOException("The native V8 session ended while mounted.");
            lifetime.Token.ThrowIfCancellationRequested();
        }
        await consumer.ConfigureAwait(false);
    }

    [DllImport("libc", EntryPoint = "eventfd")]
    private static extern int EventFd(uint initial, int flags);

    [DllImport("libc", EntryPoint = "eventfd_write")]
    private static extern int WakeFd(int fd, ulong value);
}
