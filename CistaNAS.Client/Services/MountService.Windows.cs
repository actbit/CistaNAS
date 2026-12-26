using System.Collections.Concurrent;
using CistaNAS.Client.Api;
using DokanNet;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.FileSystem.Fuse;

namespace CistaNAS.Client.Services;

public sealed partial class MountService
{
    public static bool SupportsDriveMount => true;

    // DokanInit/DokanShutdown are process-wide. Do not shut down the library
    // when closing one volume while another remains mounted.
    private static readonly Lazy<DokanNet.Dokan> Library = new(() => new DokanNet.Dokan(logger: null!));
    private readonly ConcurrentDictionary<string, MountedVolume> _mounted = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim v8WriterAdmission = new(1, 1);

    /// <summary>
    /// E2EE ボリュームをマウントする。サーバー側マウント + クライアント側で鍵復号。
    /// 共有 v2 ボリューム（KeyEpoch ≥ 1）では全 epoch の GroupKey を ECDH identity 秘密鍵で
    /// アンラップして v2 状態として登録する。秘密鍵は E2EE 共有パスワードから
    /// 決定論的に導出し（永続化ストレージには存在しない）、アンラップ後に破棄する。
    /// オーナー（password wrap）のみ残置 v1 ファイルの読み取り用に masterKey も復元する
    /// （v2 メンバーの wrapped-key は GroupKey wrap と同型のため masterKey としては扱わない）。
    /// </summary>
    public async Task MountE2eeAsync(string volumeName, string driveLetter, CistaNasApiClient api,
        string username, string password, string e2eePassword)
    {
        if (_mounted.ContainsKey(volumeName))
            throw new InvalidOperationException($"ボリューム '{volumeName}' は既にマウントされています。");

        var fileSystem = await OpenE2eeFileSystemAsync(volumeName, api, username, password, e2eePassword);
        await MountDokanAsync(volumeName, driveLetter, new CistaNasE2eeDokanFileSystem(fileSystem));
    }

    /// <summary>
    /// サーバー暗号化ボリュームをマウントする。サーバー側で復号されるためクライアント側鍵不要。
    /// </summary>
    public async Task MountServerAsync(string volumeName, string driveLetter, CistaNasApiClient api,
        string username, string password)
    {
        if (_mounted.ContainsKey(volumeName))
            throw new InvalidOperationException($"ボリューム '{volumeName}' は既にマウントされています。");

        // サーバー側マウント
        await CistaNasApiClientVolumes.MountVolumeAsync(api, volumeName, password);

        var fs = new CistaNasFileSystem(api, volumeName);
        await MountDokanAsync(volumeName, driveLetter, fs);
    }

    /// <summary>
    /// 平文（暗号化なし）ボリュームをマウントする。
    /// </summary>
    public async Task MountPlainAsync(string volumeName, string driveLetter, CistaNasApiClient api)
    {
        if (_mounted.ContainsKey(volumeName))
            throw new InvalidOperationException($"ボリューム '{volumeName}' は既にマウントされています。");

        // サーバー側マウント（パスワードなし）
        await CistaNasApiClientVolumes.MountVolumeAsync(api, volumeName, "");

        var fs = new CistaNasFileSystem(api, volumeName);
        await MountDokanAsync(volumeName, driveLetter, fs);
    }

    internal async Task MountV8OwnerReadOnlyAsync(string mountKey, string driveLetter,
        CistaNasV8SigningIdentityClient client, V8OwnerVolumesSession owner, V8OwnOwnerVolume volume,
        V8ContactIdentityCard card, ReadOnlyMemory<byte> volumePassword, CancellationToken loginLifetime)
    {
        if ((!client.IsNumericLoopbackSession && !client.IsVerifiedNormalReadOnlySession) || !loginLifetime.CanBeCanceled)
            throw new NotSupportedException("This V8 drive mode requires a live private or verified normal read login.");
        if (client.IsVerifiedNormalReadOnlySession) await client.ConfirmNormalReadModeAsync(owner, loginLifetime);
        if (driveLetter.Length != 2 || driveLetter[0] is < 'A' or > 'Z' || driveLetter[1] != ':'
            || DriveInfo.GetDrives().Any(d => d.Name.StartsWith(driveLetter, StringComparison.OrdinalIgnoreCase)))
            throw new ArgumentException("Choose an unused drive letter.");
        if (_mounted.ContainsKey(mountKey)) throw new InvalidOperationException("The owner volume is already mounted.");
        var fs = await V8DokanReadOnlyFileSystem.OpenAsync(client, owner, volume, card, volumePassword,
            loginLifetime, loginLifetime);
        if (loginLifetime.IsCancellationRequested)
        {
            fs.Dispose();
            loginLifetime.ThrowIfCancellationRequested();
        }
        await MountDokanAsync(mountKey, driveLetter, fs, writeProtected: true);
        if (loginLifetime.IsCancellationRequested)
        {
            await UnmountAsync(mountKey);
            loginLifetime.ThrowIfCancellationRequested();
        }
    }

    internal async Task<V8DriveObservation> MountV8OwnerWritableAsync(string mountKey, string driveLetter,
        CistaNasV8SigningIdentityClient client, V8OwnSigningIdentity identity, V8OwnerVolumesSession owner,
        V8OwnOwnerVolume volume, V8ContactIdentityCard card, ReadOnlyMemory<byte> volumePassword,
        ReadOnlyMemory<byte> communicationPassword, CancellationToken loginLifetime)
    {
        if ((!client.IsVerifiedNormalWriterSession && !client.IsVerifiedNormalLocalWriterSession)
            || !loginLifetime.CanBeCanceled || volumePassword.IsEmpty || communicationPassword.IsEmpty)
            throw new NotSupportedException("An explicit verified V8 writer and both manual unlock passwords are required.");
        await v8WriterAdmission.WaitAsync(loginLifetime);
        try
        {
            if (driveLetter.Length != 2 || driveLetter[0] is < 'A' or > 'Z' || driveLetter[1] != ':'
                || DriveInfo.GetDrives().Any(d => d.Name.StartsWith(driveLetter, StringComparison.OrdinalIgnoreCase)))
                throw new ArgumentException("Choose an unused drive letter.");
            if (_mounted.ContainsKey(mountKey)) throw new InvalidOperationException("The owner volume is already mounted.");
            // Refuse unqualified endpoints instead of exposing an invented drive
            // capacity or falling back to a different server protocol.
            if (await client.ReadNormalWriterInitialCapacityAsync(owner, volume.Scope.VolumeId, loginLifetime) is null)
                throw new NotSupportedException("The explicit owner writer admission-capacity capability is unavailable.");
            var projection = await V8DokanProjectionSession.OpenAsync(client, identity, owner, volume, card,
                volumePassword, communicationPassword, loginLifetime, loginLifetime);
            var fs = new V8DokanWritableFileSystem(projection);
            if (loginLifetime.IsCancellationRequested)
            {
                fs.Dispose();
                loginLifetime.ThrowIfCancellationRequested();
            }
            var mounted = await MountDokanAsync(mountKey, driveLetter, fs);
            if (loginLifetime.IsCancellationRequested)
            {
                await CloseMountAsync(mountKey, mounted, force: true);
                loginLifetime.ThrowIfCancellationRequested();
            }
            return new(mounted.Closed, fs.CloseFailure);
        }
        finally { v8WriterAdmission.Release(); }
    }

    private async Task<MountedVolume> MountDokanAsync<T>(string volumeName, string driveLetter, T fs, bool writeProtected = false)
        where T : class, IDokanOperations, IDisposable
    {
        // Do not report a mounted volume (or a timeout) until native creation
        // actually finishes. Logout waits for this operation before teardown.
        MountedVolume mount = await Task.Run(() =>
        {
            try
            {
                var instance = new DokanInstanceBuilder(Library.Value).ConfigureOptions(options =>
                {
                    options.MountPoint = driveLetter;
                    // The verified V8 writer uses the private, non-persistent
                    // FixedDrive mode already qualified by the native fixture.
                    options.Options = fs is V8DokanWritableFileSystem ? DokanOptions.FixedDrive
                        : DokanOptions.FixedDrive | DokanOptions.MountManager;
                    if (writeProtected) options.Options |= DokanOptions.WriteProtection;
                    options.TimeOut = fs is V8DokanWritableFileSystem ? TimeSpan.FromSeconds(60)
                        : TimeSpan.FromMilliseconds(10000);
                    options.Version = DokanInstanceBuilder.DOKAN_VERSION;
                }).Build(fs);
                return new MountedVolume(driveLetter, instance, fs);
            }
            catch
            {
                fs.Dispose();
                throw;
            }
        });

        if (!_mounted.TryAdd(volumeName, mount))
        {
            if (mount.Writer is not null) await CloseMountAsync(volumeName, mount, force: true);
            else await Task.Run(mount.Dispose);
            throw new InvalidOperationException($"ボリューム '{volumeName}' は既にマウントされています。");
        }
        _ = WatchUnmountAsync(volumeName, mount);
        return mount;
    }

    private async Task WatchUnmountAsync(string name, MountedVolume mount)
    {
        try
        {
            if (mount.Writer is { } writer)
            {
                // Native callback plus the login cancellation prevent leaving a
                // detached or revoked writer in the mount registry.
                var revoked = Task.Delay(Timeout.InfiniteTimeSpan, writer.Lifetime);
                await Task.WhenAny(writer.NativeDetached, revoked).ConfigureAwait(false);
                await CloseMountAsync(name, mount, force: true).ConfigureAwait(false);
            }
            else if (await mount.Instance.WaitForFileSystemClosedAsync(uint.MaxValue).ConfigureAwait(false))
                await CloseMountAsync(name, mount).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            System.Diagnostics.Trace.TraceError($"Dokan のマウント監視に失敗しました: {ex}");
        }
    }

    private async Task CloseMountAsync(string name, MountedVolume mount, bool force = false)
    {
        try
        {
            if (mount.Writer is not null) await mount.CloseWriterAsync(force).ConfigureAwait(false);
            else await Task.Run(mount.Dispose).ConfigureAwait(false);
        }
        finally
        {
            // Failed/busy explicit detach remains visible and retryable. A late
            // native callback must not remove a newer instance of this volume.
            if (mount.IsClosed) _mounted.TryRemove(new KeyValuePair<string, MountedVolume>(name, mount));
        }
    }

    public Task UnmountAsync(string volumeName)
        => _mounted.TryGetValue(volumeName, out var mount) ? CloseMountAsync(volumeName, mount)
            : Task.FromException(new InvalidOperationException($"ボリューム '{volumeName}' はマウントされていません。"));

    public Task UnmountAllAsync()
        => Task.WhenAll(_mounted.ToArray().Select(item => CloseMountAsync(item.Key, item.Value, force: true)));

    public bool IsMounted(string volumeName) => _mounted.ContainsKey(volumeName);

    public string? GetMountPoint(string volumeName)
        => _mounted.TryGetValue(volumeName, out var mv) ? mv.DriveLetter : null;

    private sealed class MountedVolume(string driveLetter, DokanInstance instance, IDisposable fs)
        : IDisposable
    {
        private readonly object _closeGate = new();
        private bool _closed;
        private Task? writerClosing;
        private readonly TaskCompletionSource<bool> closedSignal = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly Task<uint>? writerNativeWait = fs is V8DokanWritableFileSystem
            ? Task.Factory.StartNew(() => instance.WaitForFileSystemClosed(uint.MaxValue),
                CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default)
            : null;
        public string DriveLetter { get; } = driveLetter;
        public DokanInstance Instance { get; } = instance;
        public V8DokanWritableFileSystem? Writer => fs as V8DokanWritableFileSystem;
        public Task<bool> Closed => closedSignal.Task;
        public bool IsClosed { get { lock (_closeGate) return _closed; } }

        public Task CloseWriterAsync(bool force)
        {
            lock (_closeGate)
            {
                if (_closed) return Task.CompletedTask;
                if (writerClosing is { IsCompleted: false }) return writerClosing;
                var writer = Writer ?? throw new InvalidOperationException("Not a V8 writer.");
                if (!force && !writer.NativeDetached.IsCompleted && !writer.TryBeginDetach())
                    throw new InvalidOperationException("Close all active files and directories before detaching the writable drive.");
                return writerClosing = Task.Run(async () =>
                {
                    bool requested = writer.NativeDetached.IsCompleted;
                    try
                    {
                        if (!requested)
                        {
                            requested = Library.Value.RemoveMountPoint(DriveLetter + "\\");
                            if (!requested && !writer.NativeDetached.IsCompleted)
                                throw new IOException("The native driver refused the exact unmount request.");
                        }
                        await writer.NativeDetached.WaitAsync(TimeSpan.FromSeconds(30)).ConfigureAwait(false);
                        uint result = await writerNativeWait!.WaitAsync(TimeSpan.FromSeconds(30)).ConfigureAwait(false);
                        if (result != 0) throw new IOException("The native driver did not confirm closure.");
                        Dispose();
                    }
                    catch
                    {
                        // Only resume an unaccepted explicit unmount, never
                        // after a successful removal with uncertain closure.
                        if (!requested && !force) writer.ResumeAfterRejectedDetach();
                        // Logout must not retain keys or accept new operations.
                        // Dispose this exact native instance; still report the
                        // verification failure to the caller.
                        if (force) Dispose();
                        throw;
                    }
                });
            }
        }

        public void Dispose()
        {
            lock (_closeGate)
            {
                if (_closed) return;
                _closed = true;
                bool failed = false;
                // DokanCloseHandle detaches this exact instance and waits for native
                // callbacks before the managed filesystem and its keys are released.
                try
                {
                    try { Instance.Dispose(); }
                    finally { fs.Dispose(); }
                }
                catch { failed = true; throw; }
                finally { closedSignal.TrySetResult(failed || Writer?.HasCloseFailure == true); }
            }
        }
    }
}
