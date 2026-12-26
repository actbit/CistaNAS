using System.Runtime.InteropServices;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto.V8;
using Microsoft.Win32.SafeHandles;

namespace CistaNAS.FileSystem.Fuse;

// Explicit private Linux-x64 libfuse 3.14 session. Not used by the CLI or normal startup.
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
        using var operations = new LinuxE2eeFuseOperations(verified.Projection, directIo: true);
        using var wake = new SafeFileHandle((nint)EventFd(0, 0x80800), ownsHandle: true);
        if (wake.IsInvalid) throw new IOException("Could not allocate the native V8 wake event.");
        int fd = (int)wake.DangerousGetHandle();
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        void Wake()
        {
            if (WakeFd(fd, 1) != 0) throw new IOException("Could not signal the native V8 session.");
        }
        using var cancel = lifetime.Token.Register(Wake);
        var worker = Task.Factory.StartNew(() => global::FuseDotNet.Fuse.RunHeaderDerivedReadOnly(
            operations, bridge, mountPoint, fd, () => ready.TrySetResult()), CancellationToken.None,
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
