using System.Collections.Concurrent;
using System.Security.Cryptography;
using CistaNAS.Shared.Crypto;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Models;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using CistaNAS.Web.Volume;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace CistaNAS.Web.Services;

/// <summary>
/// ボリュームの作成・マウント・ロック・共有を管理する Singleton Service。
/// メタデータは VolumeMetadataStore（IStorageProvider）経由で保存し、
/// volume.dat はローカルファイルシステムに配置。
/// 責務ごとに partial 分割（Lifecycle / Access / E2ee）。
/// </summary>
public sealed partial class VolumeService : IAsyncDisposable
{
    private int _disposed;
    private readonly IOptions<CistaNasOptions> _options;
    private readonly string _volumeDataPath;
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly VolumeMetadataStore _metaStore;
    private readonly IChunkStore _chunkStore;
    private readonly ILogger<VolumeService> _logger;
    private readonly E2eeCatalogDbRouter? _dbCatalog;
    private readonly bool _canonicalWrapReadQualification;

    private readonly ConcurrentDictionary<string, MountedVolume> _mounted = new();
    private readonly SemaphoreSlim _mountGate = new(1, 1);
    // 自動バックアップがローカル volume.dat を読み取る間、新規I/Oと
    // mount/lock の状態変更を止めて、書き込み途中のコピーを作らない。
    private readonly SemaphoreSlim _backupGate = new(1, 1);

    private VolumeOptions VolOpts => _options.Value.Volume;
    private string StorageProvider => _options.Value.Storage.Provider.ToLowerInvariant();

    /// <summary>1 ファイルの最大サイズ（バイト）。FileService の Upload / Patch 上限検査用。</summary>
    internal long MaxFileSizeBytes => _options.Value.Volume.MaxFileSizeBytes;
    internal VolumeHeader? TryGetMountedHeader(string volumeName)
        => _mounted.TryGetValue(volumeName, out var mounted) ? mounted.Header : null;

    /// <summary>指定ユーザーがオーナーのボリューム名一覧（home__ プレフィックスを除く）。</summary>
    public async Task<List<string>> GetOwnedVolumeNamesAsync(string username)
    {
        var result = new List<string>();
        foreach (string name in await _metaStore.ListVolumeNamesAsync())
        {
            if (name.StartsWith(VolumeHeader.HomePrefix, StringComparison.Ordinal)) continue;
            VolumeHeader? header;
            try
            {
                header = await _metaStore.LoadAsync(name);
            }
            catch (Exception ex)
            {
                // 所有者を確認できないままユーザーを削除すると、ボリュームだけが
                // 孤児化してデータへ到達できなくなる。削除不能よりもデータ保全を優先し、
                // 管理者がヘッダを復旧してから再試行できるよう中止する。
                throw new InvalidOperationException(
                    $"ボリューム '{name}' のヘッダを読み込めないため、ユーザー削除を中止しました。復旧後に再試行してください。",
                    ex);
            }
            if (header is not null && string.Equals(header.OwnerUser, username, StringComparison.Ordinal))
                result.Add(name);
        }
        return result;
    }

    public VolumeService(
        IOptions<CistaNasOptions> options,
        IServiceScopeFactory scopeFactory,
        VolumeMetadataStore metaStore,
        IChunkStore chunkStore,
        ILogger<VolumeService> logger, E2eeCatalogDbRouter? dbCatalog = null)
        : this(options, scopeFactory, metaStore, chunkStore, logger, dbCatalog, false) { }

    // Internal isolated qualification only. Ordinary DI still cannot activate
    // canonical storage until the complete writer/cutover/recovery contract exists.
    internal VolumeService(
        IOptions<CistaNasOptions> options, IServiceScopeFactory scopeFactory,
        VolumeMetadataStore metaStore, IChunkStore chunkStore,
        ILogger<VolumeService> logger, E2eeCatalogDbRouter? dbCatalog,
        bool canonicalWrapReadQualification)
    {
        _canonicalWrapReadQualification = canonicalWrapReadQualification;
        _options = options;
        _volumeDataPath = options.Value.Storage.VolumeDataPath ?? options.Value.DataRoot;
        _scopeFactory = scopeFactory;
        _metaStore = metaStore;
        _chunkStore = chunkStore;
        _logger = logger;
        _dbCatalog = dbCatalog;
        Directory.CreateDirectory(_volumeDataPath);
    }

    /// <summary>"auto" 設定時に、S3 プロバイダ使用中ならチャンクモードにするかを判定。</summary>
    private bool ShouldUseChunkMode() =>
        VolOpts.ChunkStorage == "auto" && StorageProvider != "local";

    /// <summary>_mountGate の取得/解放をカプセル化し、try/finally の繰り返しを排除する。</summary>
    private async Task UnderMountGateAsync(Func<Task> action)
    {
        await _mountGate.WaitAsync();
        try { await action(); }
        finally { _mountGate.Release(); }
    }

    /// <summary>_mountGate の取得/解放をカプセル化（戻り値あり）。</summary>
    private async Task<T> UnderMountGateAsync<T>(Func<Task<T>> action)
    {
        await _mountGate.WaitAsync();
        try { return await action(); }
        finally { _mountGate.Release(); }
    }

    /// <summary>
    /// マウント済みボリュームの Stream と Header を I/O 用に取得。
    /// 返された <see cref="IDisposable"/> は I/O 完了後に必ず Dispose すること。
    /// LockAsync はアクティブな I/O ガードがすべて解放されるまで待機する。
    /// </summary>
    public async Task<(IDisposable IoGuard, Stream Stream, VolumeHeader Header)> GetMountedForIoAsync(string name, CancellationToken ct = default)
    {
        var (guard, volume) = await TrackMountedIoAsync(name, ct);
        return (guard, volume.Stream, volume.Header);
    }

    // Ordinary chunk mutations do not use volume.dat, but must drain before backup
    // and keep their existing volume keys alive through catalog publication and cleanup.
    internal async Task<(IDisposable IoGuard, VolumeHeader Header, byte[]? MasterKey)> GetMountedKeysForIoAsync(
        string name, CancellationToken ct)
    {
        var (guard, volume) = await TrackMountedIoAsync(name, ct, keyAccess: true);
        return (guard, volume.Header, volume.MasterKey);
    }

    private async Task<(IDisposable Guard, MountedVolume Volume)> TrackMountedIoAsync(
        string name, CancellationToken ct, bool keyAccess = false)
    {
        // Registration shares the backup gate; actual I/O does not hold it.
        await _backupGate.WaitAsync(ct);
        try
        {
            if (!_mounted.TryGetValue(name, out var mv))
                throw new VolumeException($"ボリューム '{name}' はマウントされていません。")
                    { IsNotMounted = keyAccess };
            var guard = await mv.IoTracker.EnterAsync(ct);
            return (guard, mv);
        }
        finally
        {
            _backupGate.Release();
        }
    }

    /// <summary>
    /// ローカル volume.dat のバックアップ用に、新規I/Oと mount/lock を停止し、
    /// 既存I/Oがすべて完了した状態を作る。返却されたハンドルを破棄すると再開する。
    /// </summary>
    public async Task<IDisposable> AcquireBackupLockAsync(CancellationToken ct = default)
    {
        await _mountGate.WaitAsync(ct);
        try
        {
            await _backupGate.WaitAsync(ct);
        }
        catch
        {
            _mountGate.Release();
            throw;
        }

        try
        {
            await Task.WhenAll(_mounted.Values.Select(volume => volume.IoTracker.WaitForZeroAsync()));
            return new BackupLockReleaser(_backupGate, _mountGate);
        }
        catch
        {
            _backupGate.Release();
            _mountGate.Release();
            throw;
        }
    }

    /// <summary>マウント済みボリュームの Header のみ取得（Stream 不要・I/O 追跡なし）。</summary>
    public (VolumeHeader Header, Stream Stream) GetMounted(string name)
    {
        if (!_mounted.TryGetValue(name, out var mv))
            throw new VolumeException($"ボリューム '{name}' はマウントされていません。");
        return (mv.Header, mv.Stream);
    }

    /// <summary>マウント済みボリュームの Header と MasterKey を取得（Stream は不要なケース用）。</summary>
    public (VolumeHeader Header, byte[]? MasterKey) GetMountedKeys(string name)
    {
        if (!_mounted.TryGetValue(name, out var mv))
            throw new VolumeException($"ボリューム '{name}' はマウントされていません。") { IsNotMounted = true };
        return (mv.Header, mv.MasterKey);
    }

    /// <summary>ボリュームがチャンクストレージモードか。</summary>
    public bool IsChunkMode(string name)
    {
        var (header, _) = GetMountedKeys(name);
        return header.StorageMode == "chunk";
    }

    public bool IsMounted(string name) => _mounted.ContainsKey(name);

    /// <summary>現在マウントされているボリューム名のスナップショットを返す。</summary>
    public IReadOnlyList<string> GetMountedVolumeNames()
        => _mounted.Keys.OrderBy(name => name, StringComparer.Ordinal).ToArray();

    /// <summary>
    /// 保存先に存在するボリューム名のスナップショットを返す。
    /// バックグラウンド監査・GCは、暗号化ボリュームを勝手にマウントせずに
    /// 保存済みメタデータを調べる必要があるため、マウント状態とは分離する。
    /// </summary>
    public async Task<IReadOnlyList<string>> ListStoredVolumeNamesAsync(CancellationToken ct = default)
    {
        var legacy = await _metaStore.ListVolumeNamesAsync(ct);
        var v3 = await _metaStore.ListV3VolumeNamesAsync(ct);
        var v4 = await _metaStore.ListV4VolumeNamesAsync(ct);
        return legacy.Concat(v3).Concat(v4)
            .Distinct(StringComparer.Ordinal)
            .OrderBy(name => name, StringComparer.Ordinal)
            .ToArray();
    }

    /// <summary>保存済みVolumeHeaderを取得する。存在しない場合は例外。</summary>
    public async Task<VolumeHeader> GetStoredHeaderAsync(string name, CancellationToken ct = default)
    {
        ValidateStorageName(name);
        return await _metaStore.LoadAsync(name, ct)
            ?? throw new VolumeException($"ボリューム '{name}' のヘッダが見つかりません。");
    }

    // ---- マウント内部実装 ----

    private void MountInternal(string name, VolumeHeader header, byte[]? masterKey)
    {
        if (header.IsE2ee)
            throw new VolumeException(
                $"E2EE ボリューム '{name}' はチャンクストレージでのみマウントできます。");
        if (header.Encrypted && !string.Equals(header.StorageMode, "chunk", StringComparison.Ordinal))
            throw new VolumeException(
                $"暗号化ボリューム '{name}' は旧ローカルストレージ形式です。バックアップ後に新しいチャンク形式で再作成してください。");
        if (header.Encrypted && header.EffectiveCipherAlgorithm == CipherAlgorithm.Aes256Xts)
            throw new VolumeException(
                $"ボリューム '{name}' は完全性検証のない旧AES-XTS形式です。バックアップ後に新形式で再作成してください。");
        // E2EEはサーバー側で暗号化しないため、FileStream を排他保持しない。
        // サーバー暗号化の volume.dat も読み取り共有を許可する。バックアップは
        // backupGate で既存I/O完了後に入るため、読み取り専用のコピーだけが可能になる。
        var share = header.IsE2ee ? FileShare.ReadWrite : FileShare.Read;
        var fs = new FileStream(GetDataPath(name), FileMode.Open, FileAccess.ReadWrite, share, 4096, FileOptions.Asynchronous);
        Stream stream = (header.Encrypted && masterKey is not null)
            ? new AesXtsStream(fs, masterKey, header.SectorSize, fs.Length, writable: true)
            : fs;
        _mounted[name] = new MountedVolume(header, masterKey, stream);
    }

    /// <summary>チャンクモード: FileStream を開かずにマウント。データは IChunkStore 経由でアクセス。</summary>
    private void MountInternalChunked(string name, VolumeHeader header, byte[]? masterKey)
    {
        if (!header.IsE2ee && header.Encrypted && header.EffectiveCipherAlgorithm == CipherAlgorithm.Aes256Xts)
            throw new VolumeException(
                $"ボリューム '{name}' は完全性検証のない旧AES-XTS形式です。バックアップ後に新形式で再作成してください。");
        // チャンクモードでは FileStream を持たない。ダミーの空ストリームを設定。
        // GetMounted() はチャンクモードでは呼ばれない前提（GetMountedKeys を使用）。
        _mounted[name] = new MountedVolume(header, masterKey, Stream.Null);
    }

    // ---- クラッシュ復旧 ----

    /// <summary>
    /// マウント直後に未コミットジャーナルがあればカタログを修復し、ジャーナルをクリアする。
    /// FileService（Scoped）をスコープ経由で取得する。復旧が完了しない場合は、
    /// 不正データ・一時 I/O 障害を問わずマウントを取り消し、通常の書き込みを
    /// 受け付けない。復旧成功を確認してからのみマウント済み状態を返す。
    /// </summary>
    private async Task RecoverMountedVolumeAsync(string name)
    {
        try
        {
            await using var scope = _scopeFactory.CreateAsyncScope();
            var header = _mounted.TryGetValue(name, out var mounted)
                ? mounted.Header
                : throw new VolumeException($"ボリューム '{name}' はマウントされていません。");
            if (header.IsE2ee)
            {
                var e2eeFileService = scope.ServiceProvider.GetRequiredService<E2eeFileService>();
                await e2eeFileService.RecoverJournalAsync(name);
            }
            else
            {
                var fileService = scope.ServiceProvider.GetRequiredService<FileService>();
                await fileService.RecoverJournalAsync(name);
            }
        }
        catch (InvalidDataException ex)
        {
            _logger.LogWarning(ex, "ボリューム '{Volume}' の復旧データが不正なため、マウントを中止します。", name);
            await UnmountAfterRecoveryFailureAsync(name);
            throw new VolumeException($"ボリューム '{name}' の復旧データが不正です。保存内容を確認してください。");
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "ボリューム '{Volume}' のジャーナル復旧に失敗しました。", name);
            await UnmountAfterRecoveryFailureAsync(name);
            throw new VolumeException(
                $"ボリューム '{name}' の復旧が完了しなかったため、マウントを中止しました。保存先を確認して再試行してください。",
                ex);
        }
    }

    /// <summary>
    /// 復旧失敗時に、マウント済み状態を残さず安全にストリームと鍵を破棄する。
    /// 呼び出し元は _mountGate を保持しているため LockAsync を経由しない。
    /// </summary>
    private async Task UnmountAfterRecoveryFailureAsync(string name)
    {
        if (!_mounted.TryRemove(name, out var mv)) return;

        mv.IoTracker.Close();
        await mv.IoTracker.WaitForZeroAsync();
        try { mv.Stream.Dispose(); }
        finally
        {
            if (mv.MasterKey is not null) CryptographicOperations.ZeroMemory(mv.MasterKey);
        }
    }

    // ---- 内部ヘルパ ----

    private async Task<VolumeHeader> LoadHeaderOrThrowAsync(string name)
    {
        return (await LoadHeaderIfExistsAsync(name))
            ?? throw new VolumeException($"ボリューム '{name}' が見つかりません。");
    }

    private async Task<VolumeHeader?> LoadHeaderIfExistsAsync(string name)
    {
        var header = await _metaStore.LoadAsync(name);
        if (header is null) return null;
        if (!_canonicalWrapReadQualification)
        {
            if (header.ServerPasswordWrapAuthority is not null)
                throw new VolumeException("このボリュームの正規鍵管理はまだ検証済みの通常経路で利用できません。");
            return header;
        }
        // Only the isolated qualification fixture projects the DB's current
        // password membership into a freshly read in-memory header.
        var wraps = await new ServerVolumePasswordWrapAuthority(_scopeFactory)
            .ReadCanonicalVolumeAsync(header, CancellationToken.None);
        if (wraps is not null)
            foreach (var pair in wraps) header.UserKeys.Add(pair.Key, pair.Value);
        return header;
    }

    private void RefreshMountedHeader(string name, VolumeHeader updated)
    {
        if (_mounted.TryGetValue(name, out var mv))
            mv.UpdateHeader(updated);
    }

    private static VolumeInfo ToInfo(string name, VolumeHeader h, bool mounted)
    {
        var wrapTypes = h.UserKeys.Count > 0
            ? h.UserKeys.ToDictionary(kvp => kvp.Key, kvp => kvp.Value.WrapType, StringComparer.Ordinal)
            : null;
        // E2EE の暗号方式はサーバー側 CipherAlgorithm ではなく、各ユーザーの
        // wrapped master key に保持される。VolumeInfo では代表値として owner
        // または先頭の wrapped key の方式を返す。
        string cipherAlgorithm = h.IsE2ee
            ? h.UserKeys.Values.Select(x => x.WrappedMasterKey.Algorithm)
                .FirstOrDefault(x => !string.IsNullOrWhiteSpace(x)) ?? "aes-256-gcm"
            : h.CipherAlgorithm;
        return new(name, mounted, h.Encrypted, h.OwnerUser, h.CreatedAt,
            h.UserKeys.Keys.ToList(), h.EncryptionMode,
            cipherAlgorithm, h.KeySize,
            h.AuthorizedGroups.ToList(),
            name.StartsWith(VolumeHeader.HomePrefix, StringComparison.Ordinal),
            wrapTypes,
            h.RequiresV5GroupTransport,
            h.RequiresV7GroupTransport,
            h.UsesChaCha20Chunks);
    }

    private string VolumeDir(string name) => Path.Combine(_volumeDataPath, name);
    private string GetDataPath(string name) => Path.Combine(VolumeDir(name), "volume.dat");

    private static void ValidateName(string name)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        if (name.StartsWith(VolumeHeader.HomePrefix, StringComparison.Ordinal))
            throw new VolumeException("'home__' で始まる名前は予約されています。");
        if (name.StartsWith(VolumeHeader.GroupPrefix, StringComparison.Ordinal))
            throw new VolumeException("'group__' で始まる名前は予約されています。グループボリュームは別途作成してください。");
        if (name.Length > 64)
            throw new VolumeException("ボリューム名は 64 文字以内にしてください。");
        foreach (char c in name)
        {
            if (!char.IsLetterOrDigit(c) && c != '-' && c != '_' && c != '.')
                throw new VolumeException("ボリューム名に使用できない文字が含まれています。");
        }
        if (name == "." || name == "..")
            throw new VolumeException("ボリューム名に使用できない文字が含まれています。");
    }

    /// <summary>
    /// ボリューム名をローカルデータパスへ解決する前の防御的検証。
    /// 既存の home__/group__ ボリュームも扱えるよう予約プレフィックスは
    /// 許可するが、区切り文字と親参照は常に拒否する。
    /// </summary>
    private static void ValidateStorageName(string name)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        if (Path.IsPathRooted(name)
            || name.Contains('/', StringComparison.Ordinal)
            || name.Contains('\\', StringComparison.Ordinal)
            || name is "." or ".."
            || name.Any(char.IsControl)
            || name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
            throw new VolumeException("ボリューム名に使用できない文字が含まれています。");
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 1) return;

        // すべてのマウント済みボリュームの I/O 完了を待機
        var tasks = new List<Task>(_mounted.Count);
        foreach (var kvp in _mounted)
        {
            var mv = kvp.Value;
            tasks.Add(Task.Run(async () =>
            {
                await mv.IoTracker.WaitForZeroAsync();
                mv.Stream.Dispose();
                if (mv.MasterKey is not null)
                    CryptographicOperations.ZeroMemory(mv.MasterKey);
            }));
        }
        await Task.WhenAll(tasks);

        _mounted.Clear();
        _backupGate.Dispose();
        _mountGate.Dispose();
    }

    private sealed class MountedVolume(VolumeHeader header, byte[]? masterKey, Stream stream)
    {
        private volatile VolumeHeader _header = header;
        public VolumeHeader Header { get => _header; private set => _header = value; }
        public byte[]? MasterKey { get; } = masterKey;
        public Stream Stream { get; } = stream;
        public ActiveIoTracker IoTracker { get; } = new();
        public void UpdateHeader(VolumeHeader h) => Header = h;
    }

    private sealed class BackupLockReleaser(SemaphoreSlim backupGate, SemaphoreSlim mountGate) : IDisposable
    {
        private int _released;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _released, 1) != 0) return;
            backupGate.Release();
            mountGate.Release();
        }
    }

    /// <summary>
    /// マウント済みボリュームのアクティブ I/O 数を追跡し、
    /// <see cref="LockAsync"/> がすべての I/O 完了を待機できるようにする。
    /// </summary>
    private sealed class ActiveIoTracker
    {
        private int _activeCount;
        private bool _closed; // 新規 I/O 受付停止（アンマウント開始以降）
        private readonly object _gate = new();
        private TaskCompletionSource<object?>? _zeroTcs;

        public Task<IDisposable> EnterAsync(CancellationToken ct)
        {
            // _closed チェックと _activeCount インクリメントを同一ロック内で原子化し、
            // アンマウント中の新規 I/O 受付を確実に拒否する（use-after-dispose 防止）。
            lock (_gate)
            {
                if (_closed)
                    throw new VolumeException("ボリュームはアンマウント中です。");
                _activeCount++;
            }
            return Task.FromResult<IDisposable>(new Releaser(this));
        }

        /// <summary>新規 I/O の受付を停止する（アンマウント開始時に呼ぶ）。既存 I/O は継続し完了を待つ。</summary>
        public void Close()
        {
            lock (_gate)
            {
                _closed = true;
            }
        }

        /// <summary>アクティブ I/O がゼロになるまで待機する。</summary>
        public async Task WaitForZeroAsync()
        {
            TaskCompletionSource<object?>? tcs;
            lock (_gate)
            {
                if (_activeCount == 0)
                    return;
                // 既存の TCS があれば再利用し、なければ新規作成
                tcs = _zeroTcs;
                if (tcs is null)
                {
                    tcs = new TaskCompletionSource<object?>(TaskCreationOptions.RunContinuationsAsynchronously);
                    _zeroTcs = tcs;
                }
            }
            await tcs.Task;
        }

        private void Exit()
        {
            // lock 内で _activeCount をデクリメントし、ゼロになったら _zeroTcs を完了
            bool shouldSignal;
            lock (_gate)
            {
                _activeCount--;
                shouldSignal = _activeCount == 0;
                if (shouldSignal)
                {
                    _zeroTcs?.TrySetResult(null);
                    _zeroTcs = null;
                }
            }
        }

        private sealed class Releaser(ActiveIoTracker tracker) : IDisposable
        {
            public void Dispose() => tracker.Exit();
        }
    }
}
