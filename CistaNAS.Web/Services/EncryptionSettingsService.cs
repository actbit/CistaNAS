using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CistaNAS.Shared.Crypto;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Models;
using Microsoft.Extensions.Options;

namespace CistaNAS.Web.Services;

/// <summary>
/// 暗号化関連設定 (appsettings.json の CistaNas:Volume セクション) の永続化サービス (H-6)。
///
/// 旧実装は Pages/Settings.razor が直接 appsettings.json を読み書きしており、
/// コンテナ環境でのバインドマウント上書き・プロセス再起動未反映・フォーマット劣化
/// の問題があった。本サービスでは DataRoot 配下の "cista-settings.json" に
/// ユーザー設定を保存し、起動時に自動ロードする。
/// </summary>
public sealed class EncryptionSettingsService
{
    private readonly CistaNasOptions _options;
    private readonly ILogger<EncryptionSettingsService> _logger;
    // Singleton 内で、読み取り→変更→原子的置換→メモリ反映を一括して保護する。
    private readonly object _settingsGate = new();
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    public EncryptionSettingsService(IOptions<CistaNasOptions> options, ILogger<EncryptionSettingsService> logger)
    {
        _options = options.Value;
        _logger = logger;
    }

    /// <summary>設定ファイルのパス。DataRoot 配下。</summary>
    private string SettingsPath => Path.Combine(_options.DataRoot, "cista-settings.json");

    /// <summary>現在の暗号化設定（メモリ上の CistaNasOptions）を返す。</summary>
    public VolumeOptions CurrentVolumeOptions() => _options.Volume;

    /// <summary>現在の認証設定（メモリ上の CistaNasOptions）を返す。</summary>
    public AuthOptions CurrentAuthOptions() => _options.Auth;

    /// <summary>現在の共有設定（メモリ上の CistaNasOptions）を返す。</summary>
    public SharingOptions CurrentSharingOptions() => _options.Sharing;

    /// <summary>
    /// サーバー全体の共有有効フラグを cista-settings.json に保存する。
    /// false でも revoke 等のセキュリティ操作は許可される（SharingPolicy 参照）。
    /// </summary>
    public void SaveSharingOptions(bool enabled)
    {
        lock (_settingsGate) SaveSharingOptionsCore(enabled);
    }

    private void SaveSharingOptionsCore(bool enabled)
    {
        try
        {
            Directory.CreateDirectory(_options.DataRoot);
            var persisted = LoadOrInitPersisted();
            persisted.Sharing = new PersistedSharing { Enabled = enabled };
            WriteAtomicSettings(SettingsPath, JsonSerializer.Serialize(persisted, JsonOptions));
            _options.Sharing.Enabled = enabled;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "共有設定の保存に失敗しました。");
            throw;
        }
    }

    /// <summary>
    /// DataRoot/cista-settings.json から VolumeOptions を読み込み、メモリ上の
    /// CistaNasOptions.Volume を更新する。ファイルが無ければ何もしない。
    /// </summary>
    public void LoadFromDiskIfExists()
    {
        lock (_settingsGate) LoadFromDiskIfExistsCore();
    }

    internal void LoadPinnedSettings(string expectedSha256)
    {
        lock (_settingsGate) LoadFromDiskIfExistsCore(expectedSha256);
    }

    private void LoadFromDiskIfExistsCore(string? expectedSha256 = null)
    {
        if (!File.Exists(SettingsPath))
        {
            if (expectedSha256 is not null) throw new InvalidDataException("Pinned settings are absent.");
            return;
        }
        try
        {
            PersistedSettings? persisted;
            if (expectedSha256 is null)
                persisted = JsonSerializer.Deserialize<PersistedSettings>(File.ReadAllText(SettingsPath), JsonOptions);
            else
            {
                using var stream = File.OpenRead(SettingsPath);
                if (stream.Length is <= 0 or > 1024 * 1024)
                    throw new InvalidDataException("Pinned settings length is invalid.");
                byte[] bytes = new byte[checked((int)stream.Length)];
                stream.ReadExactly(bytes);
                if (stream.ReadByte() != -1 ||
                    !string.Equals(Convert.ToHexString(SHA256.HashData(bytes)), expectedSha256, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("Pinned settings differ.");
                persisted = JsonSerializer.Deserialize<PersistedSettings>(bytes, JsonOptions)
                    ?? throw new InvalidDataException("Pinned settings are empty.");
            }
            if (persisted?.Volume is not null)
            {
                if (persisted.Volume.MaxFileSizeBytes is long limit)
                {
                    if (limit <= 0 || limit > (1L << 50))
                        throw new InvalidDataException("保存されたファイルサイズ上限が不正です。");
                    _options.Volume.MaxFileSizeBytes = limit;
                }
                _options.Volume.SectorSize = persisted.Volume.SectorSize;
                _options.Volume.KdfAlgorithm = persisted.Volume.KdfAlgorithm;
                _options.Volume.KdfIterations = persisted.Volume.KdfIterations;
                _options.Volume.KdfMemoryKiB = persisted.Volume.KdfMemoryKiB;
                _options.Volume.KdfTimeCost = persisted.Volume.KdfTimeCost;
                _options.Volume.KdfParallelism = persisted.Volume.KdfParallelism;
                _options.Volume.DefaultEncryptionMode = persisted.Volume.DefaultEncryptionMode;
                _options.Volume.E2eeChunkSize = persisted.Volume.E2eeChunkSize;
                _options.Volume.ChunkStorage = persisted.Volume.ChunkStorage;
                _options.Volume.ServerChunkSize = persisted.Volume.ServerChunkSize;
            }
            if (persisted?.Auth is not null)
            {
                _options.Auth.DefaultAdminUser = persisted.Auth.DefaultAdminUser;
                _options.Auth.Pbkdf2Iterations = persisted.Auth.Pbkdf2Iterations;
                _options.Auth.WebDavPbkdf2Iterations = persisted.Auth.WebDavPbkdf2Iterations;
            }
            if (persisted?.Sharing is not null)
            {
                _options.Sharing.Enabled = persisted.Sharing.Enabled;
            }
        }
        catch (Exception ex) when (expectedSha256 is null)
        {
            _logger.LogError(ex, "cista-settings.json の読み込みに失敗しました。");
        }
    }

    /// <summary>VolumeOptions を cista-settings.json に保存する。</summary>
    public void SaveVolumeOptions(VolumeOptions volume)
    {
        lock (_settingsGate) SaveVolumeOptionsCore(volume);
    }

    private void SaveVolumeOptionsCore(VolumeOptions volume)
    {
        try
        {
            Directory.CreateDirectory(_options.DataRoot);
            var persisted = LoadOrInitPersisted();
            persisted.Volume = new PersistedVolume
            {
                SectorSize = volume.SectorSize,
                KdfAlgorithm = volume.KdfAlgorithm,
                KdfIterations = volume.KdfIterations,
                KdfMemoryKiB = volume.KdfMemoryKiB,
                KdfTimeCost = volume.KdfTimeCost,
                KdfParallelism = volume.KdfParallelism,
                DefaultEncryptionMode = volume.DefaultEncryptionMode,
                E2eeChunkSize = volume.E2eeChunkSize,
                ChunkStorage = volume.ChunkStorage,
                ServerChunkSize = volume.ServerChunkSize,
                MaxFileSizeBytes = volume.MaxFileSizeBytes,
            };
            WriteAtomicSettings(SettingsPath, JsonSerializer.Serialize(persisted, JsonOptions));
            // メモリ上も更新
            _options.Volume = volume;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "cista-settings.json への保存に失敗しました。");
            throw;
        }
    }

    /// <summary>UpdateEncryptionSettingsRequest から VolumeOptions を構築して保存（ChunkStorage/ServerChunkSize は現状維持）。</summary>
    public void UpdateVolumeOptions(UpdateEncryptionSettingsRequest body)
    {
        lock (_settingsGate) UpdateVolumeOptionsCore(body);
    }

    private void UpdateVolumeOptionsCore(UpdateEncryptionSettingsRequest body)
    {
        Validate(body);
        var current = CurrentVolumeOptions();
        var updated = new VolumeOptions
        {
            SectorSize = body.SectorSize,
            KdfAlgorithm = body.KdfAlgorithm,
            KdfIterations = body.KdfIterations,
            KdfMemoryKiB = body.KdfMemoryKiB,
            KdfTimeCost = body.KdfTimeCost,
            KdfParallelism = body.KdfParallelism,
            DefaultEncryptionMode = body.DefaultEncryptionMode,
            E2eeChunkSize = body.E2eeChunkSize,
            ChunkStorage = current.ChunkStorage,
            ServerChunkSize = current.ServerChunkSize,
            MaxFileSizeBytes = current.MaxFileSizeBytes,
        };
        SaveVolumeOptionsCore(updated);
    }

    private static void Validate(UpdateEncryptionSettingsRequest body)
    {
        if (body.SectorSize is < 512 or > 4096 || body.SectorSize % 16 != 0)
            throw new ArgumentOutOfRangeException(nameof(body.SectorSize));
        // KdfAlgorithm: "argon2id"（合成）or "argon2id-raw"（単独）。
        // 未知の値は将来のアルゴリズム追加に備えて拒否する（サイレントに既定へ落とさない）
        bool isRaw = string.Equals(body.KdfAlgorithm, KdfSpec.Argon2idRaw, StringComparison.Ordinal);
        if (!isRaw && !string.Equals(body.KdfAlgorithm, KdfSpec.Argon2id, StringComparison.Ordinal))
            throw new ArgumentException("KDF アルゴリズムが不正です。", nameof(body.KdfAlgorithm));
        // KdfIterations は合成 KDF の後段 PBKDF2 反復数（argon2id-raw では不使用のため検証しない）
        if (!isRaw && body.KdfIterations is < 600_000 or > 10_000_000)
            throw new ArgumentOutOfRangeException(nameof(body.KdfIterations));
        if (body.KdfMemoryKiB is < 8192 or > 1_048_576)
            throw new ArgumentOutOfRangeException(nameof(body.KdfMemoryKiB));
        if (body.KdfTimeCost is < 1 or > 32)
            throw new ArgumentOutOfRangeException(nameof(body.KdfTimeCost));
        if (body.KdfParallelism is < 1 or > 16)
            throw new ArgumentOutOfRangeException(nameof(body.KdfParallelism));
        if (body.E2eeChunkSize is < 65_536 or > 16_777_216)
            throw new ArgumentOutOfRangeException(nameof(body.E2eeChunkSize));
        if (!string.Equals(body.DefaultEncryptionMode, "server", StringComparison.OrdinalIgnoreCase)
            && !string.Equals(body.DefaultEncryptionMode, "e2ee", StringComparison.OrdinalIgnoreCase)
            && !string.Equals(body.DefaultEncryptionMode, "none", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("暗号化モードが不正です。", nameof(body.DefaultEncryptionMode));
    }

    /// <summary>AuthOptions を cista-settings.json に保存する。</summary>
    public void SaveAuthOptions(AuthOptions auth)
    {
        lock (_settingsGate) SaveAuthOptionsCore(auth);
    }

    private void SaveAuthOptionsCore(AuthOptions auth)
    {
        try
        {
            Directory.CreateDirectory(_options.DataRoot);
            var persisted = LoadOrInitPersisted();
            persisted.Auth = new PersistedAuth
            {
                DefaultAdminUser = auth.DefaultAdminUser,
                Pbkdf2Iterations = auth.Pbkdf2Iterations,
                WebDavPbkdf2Iterations = auth.WebDavPbkdf2Iterations,
            };
            WriteAtomicSettings(SettingsPath, JsonSerializer.Serialize(persisted, JsonOptions));
            _options.Auth = auth;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "cista-settings.json への保存に失敗しました。");
            throw;
        }
    }

    /// <summary>
    /// 設定ファイルを原子的に書き込む（tmp + rename）。書き込み中のクラッシュで
    /// 0 バイトや中途切れの破損 JSON になるのを防ぎ、Pbkdf2Iterations などの
    /// セキュリティ設定が知らぬ間にデフォルト値へ強制ダウングレードされるのを防ぐ。
    /// </summary>
    private static void WriteAtomicSettings(string path, string content)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        string tmp = path + ".tmp-" + Guid.NewGuid().ToString("N");
        File.WriteAllText(tmp, content, new UTF8Encoding(false));
        File.Move(tmp, path, overwrite: true);
    }

    private PersistedSettings LoadOrInitPersisted()
    {
        if (File.Exists(SettingsPath))
        {
            try
            {
                return JsonSerializer.Deserialize<PersistedSettings>(File.ReadAllText(SettingsPath), JsonOptions)
                    ?? new PersistedSettings();
            }
            catch (JsonException ex)
            {
                _logger.LogWarning(ex, "cista-settings.json が破損しています。バックアップ後にリセットします。");
                try { File.Move(SettingsPath, SettingsPath + ".bak", overwrite: true); }
                catch (Exception moveEx) { _logger.LogWarning(moveEx, "破損設定ファイルのバックアップに失敗。"); }
                return new PersistedSettings();
            }
        }
        return new PersistedSettings();
    }

    private sealed class PersistedSettings
    {
        public PersistedVolume? Volume { get; set; }
        public PersistedAuth? Auth { get; set; }
        public PersistedSharing? Sharing { get; set; }
    }

    private sealed class PersistedVolume
    {
        public int SectorSize { get; set; }
        public string KdfAlgorithm { get; set; } = KdfSpec.Argon2id;
        public int KdfIterations { get; set; }
        public int KdfMemoryKiB { get; set; }
        public int KdfTimeCost { get; set; }
        public int KdfParallelism { get; set; }
        public string DefaultEncryptionMode { get; set; } = "server";
        public int E2eeChunkSize { get; set; }
        public string ChunkStorage { get; set; } = "local";
        public int ServerChunkSize { get; set; }
        // 未指定の旧設定では appsettings 等の設定値を保持する。
        public long? MaxFileSizeBytes { get; set; }
    }

    private sealed class PersistedAuth
    {
        public string DefaultAdminUser { get; set; } = "admin";
        public int Pbkdf2Iterations { get; set; }
        public int WebDavPbkdf2Iterations { get; set; }
    }

    private sealed class PersistedSharing
    {
        public bool Enabled { get; set; } = true;
    }
}
