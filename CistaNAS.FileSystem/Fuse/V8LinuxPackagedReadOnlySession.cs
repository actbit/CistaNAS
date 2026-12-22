using System.Runtime.InteropServices;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto.V8;
using Microsoft.Win32.SafeHandles;

namespace CistaNAS.FileSystem.Fuse;

// Explicit private Linux-x64 libfuse 3.14 session. Not used by the CLI or normal startup.
internal static class V8LinuxPackagedReadOnlySession
{
    internal static async Task RunAsync(string mountPoint, CistaNasV8SigningIdentityClient client,
        V8OwnerVolumesSession owner, V8OwnOwnerVolume volume, V8ContactIdentityCard pinnedOwner,
        Func<CancellationToken, ValueTask<byte[]>> promptVolumePassword, CancellationToken loginLifetime,
        Func<CancellationToken, Task> mounted, CancellationToken stop = default,
        Action? attachedObservation = null)
    {
        if (!OperatingSystem.IsLinux() || RuntimeInformation.ProcessArchitecture != Architecture.X64
            || !loginLifetime.CanBeCanceled)
            throw new PlatformNotSupportedException("Packaged V8 managed mount requires Linux-x64 and a live login.");
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(loginLifetime, stop);
        lifetime.Token.ThrowIfCancellationRequested();
        string bridge = Path.Combine(AppContext.BaseDirectory, "runtimes", "linux-x64", "native",
            "v8-fuse314-linux-x64.so");
        var artifact = new FileInfo(bridge);
        if (!artifact.Exists || artifact.LinkTarget is not null)
            throw new PlatformNotSupportedException("Qualified packaged libfuse 3.14 bridge is unavailable.");
        await using var verified = await V8FuseVerifiedOwnerMount.OpenAsync(mountPoint, true, client, owner,
            volume, pinnedOwner, promptVolumePassword, _ => throw new UnauthorizedAccessException(),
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
            await mounted(lifetime.Token).ConfigureAwait(false);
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

    [DllImport("libc", EntryPoint = "eventfd")]
    private static extern int EventFd(uint initial, int flags);

    [DllImport("libc", EntryPoint = "eventfd_write")]
    private static extern int WakeFd(int fd, ulong value);
}
