using System.Collections.Concurrent;
using CistaNAS.Client.Api;
using DokanNet;

namespace CistaNAS.Client.Services;

public sealed partial class MountService
{
    public static bool SupportsDriveMount => true;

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

    private async Task MountDokanAsync<T>(string volumeName, string driveLetter, T fs)
        where T : class, IDokanOperations, IDisposable
    {
        var cts = new CancellationTokenSource();
        var task = Task.Run(() =>
        {
            bool registered = false;
            try
            {
                var dokan = new DokanNet.Dokan(logger: null!);
                var builder = new DokanInstanceBuilder(dokan)
                    .ConfigureOptions(options =>
                    {
                        options.MountPoint = driveLetter;
                        options.Options = DokanOptions.FixedDrive | DokanOptions.MountManager;
                        options.TimeOut = TimeSpan.FromMilliseconds(10000);
                        options.Version = DokanInstanceBuilder.DOKAN_VERSION;
                    });

                using var instance = builder.Build(fs);
                _mounted[volumeName] = new MountedVolume(driveLetter, instance, cts, fs);
                registered = true;
                instance.WaitForFileSystemClosed(uint.MaxValue);
            }
            finally
            {
                bool removed = _mounted.TryRemove(volumeName, out _);
                if (removed || !registered)
                    fs.Dispose();
            }
        }, cts.Token);

        await Task.Delay(1000);

        if (!_mounted.ContainsKey(volumeName))
            throw new InvalidOperationException("マウントに失敗しました。");
    }

    public async Task UnmountAsync(string volumeName)
    {
        if (!_mounted.TryRemove(volumeName, out var mv))
            throw new InvalidOperationException($"ボリューム '{volumeName}' はマウントされていません。");

        new DokanNet.Dokan(logger: null!).RemoveMountPoint(mv.DriveLetter);
        mv.Cts.Cancel();
        mv.Fs.Dispose(); // マスターキー（VirtualUnlock 含む）・ファイルキー・平文チャンクをゼロクリア

        await Task.CompletedTask;
    }

    public bool IsMounted(string volumeName) => _mounted.ContainsKey(volumeName);

    public string? GetMountPoint(string volumeName)
        => _mounted.TryGetValue(volumeName, out var mv) ? mv.DriveLetter : null;

    private sealed class MountedVolume(string driveLetter, DokanInstance instance, CancellationTokenSource cts, IDisposable fs)
    {
        public string DriveLetter { get; } = driveLetter;
        public DokanInstance Instance { get; } = instance;
        public CancellationTokenSource Cts { get; } = cts;
        public IDisposable Fs { get; } = fs;
    }
}
