using System.Collections.Concurrent;
using CistaNAS.Client.Api;
using DokanNet;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Client.Services;

public sealed partial class MountService
{
    public static bool SupportsDriveMount => true;

    // DokanInit/DokanShutdown are process-wide. Do not shut down the library
    // when closing one volume while another remains mounted.
    private static readonly Lazy<DokanNet.Dokan> Library = new(() => new DokanNet.Dokan(logger: null!));
    private readonly ConcurrentDictionary<string, MountedVolume> _mounted = new(StringComparer.Ordinal);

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

    private async Task MountDokanAsync<T>(string volumeName, string driveLetter, T fs, bool writeProtected = false)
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
                    options.Options = DokanOptions.FixedDrive | DokanOptions.MountManager;
                    if (writeProtected) options.Options |= DokanOptions.WriteProtection;
                    options.TimeOut = TimeSpan.FromMilliseconds(10000);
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
            await Task.Run(mount.Dispose);
            throw new InvalidOperationException($"ボリューム '{volumeName}' は既にマウントされています。");
        }
        _ = WatchUnmountAsync(volumeName, mount);
    }

    private async Task WatchUnmountAsync(string name, MountedVolume mount)
    {
        try
        {
            if (await mount.Instance.WaitForFileSystemClosedAsync(uint.MaxValue).ConfigureAwait(false))
                await CloseMountAsync(name, mount).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            System.Diagnostics.Trace.TraceError($"Dokan のマウント監視に失敗しました: {ex}");
        }
    }

    private async Task CloseMountAsync(string name, MountedVolume mount)
    {
        try { await Task.Run(mount.Dispose).ConfigureAwait(false); }
        finally
        {
            // A late native callback must not remove a newer instance of the same volume.
            _mounted.TryRemove(new KeyValuePair<string, MountedVolume>(name, mount));
        }
    }

    public Task UnmountAsync(string volumeName)
        => _mounted.TryGetValue(volumeName, out var mount) ? CloseMountAsync(volumeName, mount)
            : Task.FromException(new InvalidOperationException($"ボリューム '{volumeName}' はマウントされていません。"));

    public Task UnmountAllAsync()
        => Task.WhenAll(_mounted.ToArray().Select(item => CloseMountAsync(item.Key, item.Value)));

    public bool IsMounted(string volumeName) => _mounted.ContainsKey(volumeName);

    public string? GetMountPoint(string volumeName)
        => _mounted.TryGetValue(volumeName, out var mv) ? mv.DriveLetter : null;

    private sealed class MountedVolume(string driveLetter, DokanInstance instance, IDisposable fs)
        : IDisposable
    {
        private readonly object _closeGate = new();
        private bool _closed;
        public string DriveLetter { get; } = driveLetter;
        public DokanInstance Instance { get; } = instance;

        public void Dispose()
        {
            lock (_closeGate)
            {
                if (_closed) return;
                _closed = true;
                // DokanCloseHandle detaches this exact instance and waits for native
                // callbacks before the managed filesystem and its keys are released.
                try { Instance.Dispose(); }
                finally { fs.Dispose(); }
            }
        }
    }
}
