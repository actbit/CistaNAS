using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CistaNAS.Shared.Crypto;
using CistaNAS.Web.Models;

namespace CistaNAS.Web.Volume;

/// <summary>
/// ボリュームヘッダ（volume.json）。低レベルな Volume 層の実装。
/// マスター鍵をユーザーごとに AES-256-GCM ラップして保存。
/// 共有ボリュームでは複数ユーザーのエントリが存在する。
/// </summary>
public sealed class VolumeHeader
{
    public const string FileName = "volume.json";
    private const int GcmTagSize = 16;
    private const int GcmNonceSize = 12;
    private const int KekSize = 32;

    /// <summary>ホームボリューム名のプレフィックス。例: "home__alice"。</summary>
    public const string HomePrefix = "home__";
    /// <summary>グループボリューム名のプレフィックス。例: "group__engineering"。</summary>
    public const string GroupPrefix = "group__";
    /// <summary>
    /// グループ E2EE ボリュームが必ず v5 のグループ transport を通ることを示す値。
    /// 旧ヘッダでは値が無くても、予約済みの <see cref="GroupPrefix"/> で v5 専用と判定する。
    /// </summary>
    public const string V5GroupTransportProtocol = "v5-group-camellia";
    public const string V7GroupTransportProtocol = "v7-group-hybrid-kem-camellia";

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    public string Name { get; set; } = "";
    public DateTimeOffset CreatedAt { get; set; }
    public bool Encrypted { get; set; } = true;
    public int SectorSize { get; set; }

    /// <summary>"server" (サーバー側暗号化) or "e2ee" (クライアント側暗号化)。</summary>
    public string EncryptionMode { get; set; } = "server";

    /// <summary>暗号化アルゴリズム。新規サーバー暗号化は認証付き chacha20。</summary>
    public string CipherAlgorithm { get; set; } = "chacha20";

    // Missing on existing volumes, including AES-GCM V7 volumes.
    public bool UsesChaCha20Chunks { get; set; }

    /// <summary>鍵長（ビット）</summary>
    public int KeySize { get; set; } = 256;

    /// <summary>ストレージモード。"local" (volume.dat) or "chunk" (S3/R2 チャンク分割)。</summary>
    public string StorageMode { get; set; } = "local";

    /// <summary>チャンクモード時のサーバー側チャンクサイズ（バイト）。EncryptionMode=="server" かつ StorageMode=="chunk" の場合に使用。</summary>
    public int ServerChunkSize { get; set; } = 4194304; // 4 MiB

    /// <summary>
    /// カタログがボリューム作成時に初期化済みか。旧ヘッダでは false のままでも、
    /// 既存カタログがある限り後方互換で読み込める。カタログが無い場合は、
    /// 新規ボリュームとして空カタログを生成せず、安全側でマウント・書き込みを拒否する。
    /// </summary>
    public bool CatalogInitialized { get; set; }

    /// <summary>E2EE チャンクサイズ（バイト）。EncryptionMode が "e2ee" の場合のみ使用。</summary>
    public int ChunkSize { get; set; } = 1048576;

    /// <summary>ボリュームの作成者（削除不可）。</summary>
    public string OwnerUser { get; set; } = "";

    /// <summary>
    /// ボリュームの stable identifier（GUID "N" 形式）。crypto format v2 の AAD に bind する。
    /// ボリューム名リネーム後も不変。新規 E2EE ボリューム作成時に生成し、
    /// 既存ボリュームは共有昇格（epoch 1 生成）時に生成する。
    /// </summary>
    public string? VolumeId { get; set; }

    // A matching DB marker is mandatory once the offline cutover has removed
    // password wraps from this header. An older DB must not restore legacy authority.
    public const string CanonicalServerPasswordWraps = "canonical-db-v1";
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public string? ServerPasswordWrapAuthority { get; set; }

    /// <summary>
    /// 共有 E2EE の GroupKey epoch。0 = v1（共有なしの単独 E2EE、masterKey 直使用）、
    /// ≥ 1 = 共有 v2 モード（GroupKey + per-file DEK）。
    /// </summary>
    public int KeyEpoch { get; set; }

    /// <summary>
    /// 最後にメンバーを剥奪した GroupKey epoch。これより前に作られたファイルは、
    /// 剥奪済みユーザーが保持した鍵で更新できるため、同じ FileId の更新を禁止する。
    /// </summary>
    public int RevocationEpoch { get; set; }

    /// <summary>
    /// epoch ごとの GroupKey（remaining members の ML-KEM / 旧 ECDH 公開鍵でラップ済み）。
    /// 旧 epoch は既存ファイル（その epoch の GroupKey でラップされた WrappedFileKey）を
    /// remaining members が引き続き読めるよう、revoke されていない限り保持する。
    /// </summary>
    public List<GroupEpochEntry> GroupKeyEpochs { get; set; } = [];

    /// <summary>epoch 単位の GroupKey wraps。</summary>
    public sealed class GroupEpochEntry
    {
        public int Epoch { get; set; }

        /// <summary>キー = ユーザー名。値 = そのユーザーの公開鍵でラップされた GroupKey。</summary>
        public Dictionary<string, UserWrappedKey> Wraps { get; set; } = new(StringComparer.Ordinal);

        public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    }

    /// <summary>ユーザーごとのラップ済み鍵。キー = ユーザー名。</summary>
    public Dictionary<string, UserWrappedKey> UserKeys { get; set; } = new(StringComparer.Ordinal);

    /// <summary>アクセスを許可されたグループ名（サーバー暗号化ボリュームのみ）。</summary>
    public HashSet<string> AuthorizedGroups { get; set; } = new(StringComparer.Ordinal);

    /// <summary>ユーザーごとのクオータ（バイト）。0 = 無制限。キー = ユーザー名。</summary>
    public Dictionary<string, long> UserQuotas { get; set; } = new(StringComparer.Ordinal);

    /// <summary>
    /// このボリュームのユーザーデータ面を通す transport protocol。
    /// 空文字は旧ヘッダとの後方互換用。
    /// </summary>
    public string TransportProtocol { get; set; } = "";

    public sealed class UserWrappedKey
    {
        public string WrapType { get; set; } = "password"; // "password", "ecdh", "ml-kem-768", or V7IdentityKey.Algorithm
        public KdfParams Kdf { get; set; } = new();
        public WrappedKey WrappedMasterKey { get; set; } = new();
        public byte[]? EphemeralPublicKey { get; set; } // ECDH only: raw 65B uncompressed point
        /// <summary>V7 hybrid or legacy ML-KEM encapsulation ciphertext.</summary>
        public byte[]? KemCiphertext { get; set; }

        /// <summary>
        /// 二相コミット用の旧ラップ。パスワード変更の BeginRewrapUser で旧エントリを退避し、
        /// 全ボリュームの再ラップ完了（CommitRewrapUser）で除去する。
        /// 退避中は旧・新どちらのパスワードでもアンラップ可能なため、途中失敗しても
        /// 「旧パスワードで開けないボリューム」（KEK 分裂）が発生しない。
        /// </summary>
        public KdfParams? PreviousKdf { get; set; }
        public WrappedKey? PreviousWrappedMasterKey { get; set; }

        /// <summary>将来拡張用のメタデータ（KeyId / DeviceId / Signature 等）。
        /// Identity key 署名モデル導入時に使用。現行プロトコルでは未使用。</summary>
        public Dictionary<string, string>? Extensions { get; set; }
    }

    public sealed class KdfParams
    {
        /// <summary>"argon2id"（Argon2id+PBKDF2 合成、現行）or "argon2id-raw"（Argon2id 単独）or "pbkdf2-sha256"（レガシー単段）。</summary>
        public string Algorithm { get; set; } = KdfSpec.Pbkdf2Sha256;
        /// <summary>argon2id: 後段 PBKDF2 の反復数。argon2id-raw: 不使用（0）。pbkdf2-sha256: PBKDF2 反復数。</summary>
        public int Iterations { get; set; }
        /// <summary>argon2id 前段のメモリ量（KiB）。レガシー pbkdf2 では 0。</summary>
        public int MemoryKiB { get; set; }
        /// <summary>argon2id 前段のパス数（t）。レガシー pbkdf2 では 0。</summary>
        public int TimeCost { get; set; }
        /// <summary>argon2id 前段の並列度。レガシー pbkdf2 では 0。</summary>
        public int Parallelism { get; set; }
        public byte[] Salt { get; set; } = [];

        /// <summary>KdfSpec に変換（導出に渡す用）。</summary>
        public KdfSpec ToKdfSpec() => new(Algorithm, Iterations, MemoryKiB, Parallelism, TimeCost);

        /// <summary>現行既定（Argon2id 合成）の KdfParams を生成する。</summary>
        public static KdfParams FromSpec(KdfSpec spec, byte[] salt) => new()
        {
            Algorithm = spec.Algorithm,
            Iterations = spec.Iterations,
            MemoryKiB = spec.MemoryKiB,
            TimeCost = spec.TimeCost,
            Parallelism = spec.Parallelism,
            Salt = salt,
        };
    }

    public sealed class WrappedKey
    {
        public string Algorithm { get; set; } = "aes-256-gcm";
        public byte[] Nonce { get; set; } = [];
        public byte[] Ciphertext { get; set; } = [];
        public byte[] Tag { get; set; } = [];
    }

    /// <summary>
    /// E2EE ボリュームを作成。マスターキーはクライアントで生成・ラップ済み。
    /// </summary>
    public static VolumeHeader CreateE2ee(
        string name, string username, UserWrappedKey wrappedKey, int chunkSize)
    {
        return new VolumeHeader
        {
            Name = name,
            CreatedAt = DateTimeOffset.UtcNow,
            Encrypted = true,
            EncryptionMode = "e2ee",
            StorageMode = "chunk", // E2EEはチャンクモード必須
            ChunkSize = chunkSize,
            SectorSize = 0,
            OwnerUser = username,
            VolumeId = Guid.NewGuid().ToString("N"),
            UserKeys = { [username] = wrappedKey },
        };
    }

    /// <summary>E2EE ボリュームにユーザーの wrapped key を追加（クライアント側で再ラップ済み）。</summary>
    public void AddWrappedKey(string username, UserWrappedKey wrappedKey)
    {
        UserKeys[username] = wrappedKey;
    }

    // ---- 共有 v2（GroupKey epoch） ----

    /// <summary>VolumeId を取得。未生成なら新規生成してヘッダに設定する。</summary>
    public string EnsureVolumeId()
    {
        if (string.IsNullOrEmpty(VolumeId))
            VolumeId = Guid.NewGuid().ToString("N");
        return VolumeId;
    }

    /// <summary>共有 v2 モード（GroupKey epoch 運用中）か。</summary>
    public bool IsGroupE2ee => KeyEpoch >= 1;

    /// <summary>指定 epoch の GroupKey wraps エントリを取得。無ければ null。</summary>
    public GroupEpochEntry? GetGroupEpoch(int epoch)
        => GroupKeyEpochs.FirstOrDefault(e => e.Epoch == epoch);

    /// <summary>指定ユーザー宛ての、指定 epoch の GroupKey wrap を取得。無ければ null。</summary>
    public UserWrappedKey? GetGroupKeyWrap(int epoch, string username)
        => GetGroupEpoch(epoch)?.Wraps.GetValueOrDefault(username);

    /// <summary>
    /// 新しい GroupKey epoch を登録する。wraps は remaining members 分のみ
    /// （削除されたメンバー宛ての wrap を含めてはならない — クライアント側で生成）。
    /// </summary>
    public GroupEpochEntry AddGroupEpoch(int epoch, Dictionary<string, UserWrappedKey> wraps)
    {
        if (GetGroupEpoch(epoch) is not null)
            throw new VolumeException($"GroupKey epoch {epoch} は既に存在します。");
        var entry = new GroupEpochEntry { Epoch = epoch, Wraps = wraps };
        GroupKeyEpochs.Add(entry);
        KeyEpoch = epoch;
        return entry;
    }

    /// <summary>指定ユーザーの全鍵エントリ（UserKeys + 全 epoch の GroupKey wraps）を削除（revoke）。</summary>
    public bool RemoveUserEverywhere(string username)
    {
        bool removed = UserKeys.Remove(username);
        foreach (var entry in GroupKeyEpochs)
            removed |= entry.Wraps.Remove(username);
        return removed;
    }

    /// <summary>
    /// crypto format v2: 現行 epoch の GroupKey wraps にメンバー追加分の wrap を登録する。
    /// rotation は伴わない（追加メンバーは現行 epoch 以降のデータのみ読める — 追加は新データ権限のみ）。
    /// 旧 epoch の wraps は不変。既に wrap を持つユーザーは拒否（誤って別の GroupKey で上書きしないため）。
    /// </summary>
    public void AddGroupKeyWrap(int epoch, string username, UserWrappedKey wrappedKey)
    {
        if (epoch != KeyEpoch)
            throw new VolumeException($"epoch {epoch} は現行 epoch（{KeyEpoch}）ではありません。");
        var entry = GetGroupEpoch(epoch)
            ?? throw new VolumeException($"GroupKey epoch {epoch} が存在しません（共有 v2 に移行されていません）。");
        if (entry.Wraps.ContainsKey(username))
            throw new VolumeException($"ユーザー '{username}' は既に epoch {epoch} の GroupKey を持っています。");
        entry.Wraps[username] = wrappedKey;
    }

    public bool IsE2ee => EncryptionMode == "e2ee";

    /// <summary>
    /// v5 のグループ transport を必須とするボリュームか。
    /// 予約済み group__ 名を旧ヘッダにも適用し、旧データが v1 API へ迂回できないようにする。
    /// </summary>
    public bool RequiresV5GroupTransport =>
        string.Equals(TransportProtocol, V5GroupTransportProtocol, StringComparison.Ordinal)
        || (IsE2ee && !RequiresV7GroupTransport
            && Name.StartsWith(GroupPrefix, StringComparison.Ordinal));

    /// <summary>v7 のハイブリッドKEMグループ transport を必須とするボリュームか。</summary>
    public bool RequiresV7GroupTransport =>
        string.Equals(TransportProtocol, V7GroupTransportProtocol, StringComparison.Ordinal);

    /// <summary>旧データ面へ迂回できない、v5/v7いずれかのグループ transport を必須とするか。</summary>
    public bool RequiresGroupTransport => RequiresV5GroupTransport || RequiresV7GroupTransport;

    /// <summary>CipherAlgorithm 文字列をパースした実効値。旧未設定ヘッダは AES-256-XTS。</summary>
    public CistaNAS.Shared.Crypto.CipherAlgorithm EffectiveCipherAlgorithm =>
        string.IsNullOrEmpty(CipherAlgorithm)
            ? CistaNAS.Shared.Crypto.CipherAlgorithm.Aes256Xts
            : CipherAlgorithmExtensions.ParseCipherAlgorithm(CipherAlgorithm);

    /// <summary>実効セクタサイズ（バイト）。未設定時は 4096。</summary>
    public int EffectiveSectorSize => SectorSize > 0 ? SectorSize : 4096;

    /// <summary>実効サーバーチャンクサイズ（バイト）。未設定時は 4 MiB。</summary>
    public int EffectiveServerChunkSize => ServerChunkSize > 0 ? ServerChunkSize : 4194304;

    /// <summary>
    /// KEK 導出: KDF スペックに応じて Argon2id+PBKDF2 合成 / Argon2id 単独 / レガシー PBKDF2 単段を使い分ける。
    /// ソルトは SHA256(username) || salt（ユーザー名がソルトの一部 → 同じパスワードでもユーザー違いで別 KEK）。
    /// ヘッダ保存の Argon2id パラメータは上限チェックする（改ざんによるメモリ/CPU DoS 対策）。
    /// </summary>
    private static byte[] DeriveKek(string username, string password, byte[] salt, KdfSpec spec)
    {
        if (spec.IsArgon2Family && !spec.IsValidArgon2Family())
            throw new InvalidDataException("ボリュームヘッダの Argon2id KDF パラメータが上限を超えています。");
        return KeyDerivation.DeriveKek(username, password, salt, spec, KekSize);
    }

    private static (byte[] Nonce, byte[] Ciphertext, byte[] Tag) WrapKey(byte[] masterKey, byte[] kek)
    {
        byte[] nonce = RandomNumberGenerator.GetBytes(GcmNonceSize);
        byte[] ct = new byte[masterKey.Length];
        byte[] tag = new byte[GcmTagSize];
        using (var gcm = new AesGcm(kek, GcmTagSize))
            gcm.Encrypt(nonce, masterKey, ct, tag);
        return (nonce, ct, tag);
    }

    private static byte[] UnwrapKey(WrappedKey wk, byte[] kek)
    {
        byte[] master = new byte[wk.Ciphertext.Length];
        using var gcm = new AesGcm(kek, GcmTagSize);
        gcm.Decrypt(wk.Nonce, wk.Ciphertext, wk.Tag, master);
        return master;
    }

    // ---- 公開 API ----

    /// <summary>新しいボリュームの header＋マスター鍵を生成する。</summary>
    public static (VolumeHeader Header, byte[]? MasterKey) Create(
        string name, string? username, string? password, int sectorSize, KdfSpec kdf, bool encrypted = true, string cipherAlgorithm = "chacha20")
    {
        if (!encrypted)
        {
            return (new VolumeHeader
            {
                Name = name,
                CreatedAt = DateTimeOffset.UtcNow,
                Encrypted = false,
                SectorSize = sectorSize,
                OwnerUser = username ?? "",
                CipherAlgorithm = cipherAlgorithm,
                KeySize = GetKeySize(cipherAlgorithm),
            }, null);
        }

        ArgumentException.ThrowIfNullOrEmpty(username);
        ArgumentException.ThrowIfNullOrEmpty(password);

        byte[] master = KeyDerivation.NewMasterKey();
        var header = new VolumeHeader
        {
            Name = name,
            CreatedAt = DateTimeOffset.UtcNow,
            Encrypted = true,
            SectorSize = sectorSize,
            OwnerUser = username,
            CipherAlgorithm = cipherAlgorithm,
            KeySize = GetKeySize(cipherAlgorithm),
        };
        // Assign identity at creation; existing volumes keep their original metadata until a controlled import.
        header.EnsureVolumeId();
        header.AddUserWrap(username, password, master, kdf);
        return (header, master);
    }

    /// <summary>暗号化アルゴリズムから鍵長を取得。</summary>
    private static int GetKeySize(string cipherAlgorithm) => cipherAlgorithm switch
    {
        "aes-256-xts" => 256,
        "aes-256-gcm" => 256,
        "chacha20" or "chacha20-xts" or "chacha20-poly1305" => 256,
        _ => 256,  // デフォルト
    };

    /// <summary>追加ユーザーのためにマスター鍵をラップして登録。</summary>
    public void AddUserWrap(string username, string password, byte[] masterKey, KdfSpec kdf)
    {
        ArgumentException.ThrowIfNullOrEmpty(username);
        ArgumentException.ThrowIfNullOrEmpty(password);

        byte[] salt = KeyDerivation.NewSalt();
        byte[] kek = DeriveKek(username, password, salt, kdf);
        try
        {
            var (nonce, ct, tag) = WrapKey(masterKey, kek);
            UserKeys[username] = new UserWrappedKey
            {
                Kdf = KdfParams.FromSpec(kdf, salt),
                WrappedMasterKey = new WrappedKey { Nonce = nonce, Ciphertext = ct, Tag = tag },
            };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
        }
    }

    /// <summary>ユーザーのアクセス権を削除。オーナーは削除不可。</summary>
    public bool RemoveUserWrap(string username)
    {
        if (username == OwnerUser)
            throw new VolumeException("オーナーは削除できません。");
        return UserKeys.Remove(username);
    }

    // ---- 二相コミット再ラップ（パスワード変更時の KEK 分裂防止） ----
    //
    // 全ボリュームの再ラップをアトミックに行うことはできないため、旧ラップを
    // Previous* に退避させたまま新ラップへ切り替える。全ボリュームの準備が
    // 完了してから CommitRewrapUser で旧ラップを除去する。途中で失敗した場合は
    // 呼び出し側が第 1 相前に取得した旧エントリのスナップショットへ復元する。
// コミット前にプロセスが死んだ場合は Previous* が残留するため、次回マウント時に
// <see cref="ClearStalePreviousWrap"/> で撤去する。

    /// <summary>
    /// 再ラップの第 1 相: 旧ラップを Previous* に退避し、新パスワードで再ラップした
    /// エントリへ置き換える。この時点では旧パスワードでもアンラップ可能（<see cref="UnwrapMasterKey"/>）。
    /// </summary>
    public void BeginRewrapUser(string username, string oldPassword, string newPassword, KdfSpec kdf)
    {
        if (!UserKeys.TryGetValue(username, out var entry))
            throw new VolumeException($"ユーザー '{username}' はこのボリュームにアクセス権がありません。");
        if (!string.Equals(entry.WrapType, "password", StringComparison.Ordinal))
        {
            // ECDH wrap（wrapType "ecdh"）は相手の identity 公開鍵でラップされており、
            // login パスワードからは復号できない（Kdf も "none"）。identity 鍵の導出パスワードが
            // 不変である限り既存 wrap は有効なので、login パスワード変更の再ラップ対象外として
            // 無変更のままスキップする。ここで再ラップを試みると "none" の KDF 導出で例外となり
            // 再ラップ全体が失敗 → ECDH 共有を受けたユーザーはパスワード変更できなくなる。
            return;
        }

        byte[] oldKek = DeriveKek(username, oldPassword, entry.Kdf.Salt, entry.Kdf.ToKdfSpec());
        try
        {
            byte[] masterKey = UnwrapKey(entry.WrappedMasterKey, oldKek);
            try
            {
                byte[] newSalt = KeyDerivation.NewSalt();
                byte[] newKek = DeriveKek(username, newPassword, newSalt, kdf);
                try
                {
                    var (nonce, ct, tag) = WrapKey(masterKey, newKek);
                    var updated = new UserWrappedKey
                    {
                        WrapType = entry.WrapType,
                        Kdf = KdfParams.FromSpec(kdf, newSalt),
                        WrappedMasterKey = new WrappedKey { Nonce = nonce, Ciphertext = ct, Tag = tag },
                        EphemeralPublicKey = entry.EphemeralPublicKey,
                        KemCiphertext = entry.KemCiphertext,
                        Extensions = entry.Extensions,
                        // 旧ラップを退避（二相コミットの第 2 相で除去）
                        PreviousKdf = entry.Kdf,
                        PreviousWrappedMasterKey = entry.WrappedMasterKey,
                    };
                    UserKeys[username] = updated;
                }
                finally { CryptographicOperations.ZeroMemory(newKek); }
            }
            finally { CryptographicOperations.ZeroMemory(masterKey); }
        }
        finally { CryptographicOperations.ZeroMemory(oldKek); }
    }

    /// <summary>再ラップの第 2 相: 退避した旧ラップを除去し、新ラップへ確定する。</summary>
    public void CommitRewrapUser(string username)
    {
        if (!UserKeys.TryGetValue(username, out var entry))
            throw new VolumeException($"ユーザー '{username}' はこのボリュームにアクセス権がありません。");
        entry.PreviousKdf = null;
        entry.PreviousWrappedMasterKey = null;
    }

    /// <summary>
    /// 二相コミットの第 2 相完了前にプロセスが死んだ場合、Previous* がヘッダに永続化したまま残る
    /// （旧パスワードが失効しない）。現行ラップでのアンラップに成功した後（= マウント認証成功後）に
    /// 呼ぶと、そのユーザーの Previous* は確実に中断物なので除去する。
    /// 除去が発生したら true を返す。呼び出し側はヘッダを保存して撤去を永続化すること。
    /// </summary>
    public bool ClearStalePreviousWrap(string username)
    {
        if (!UserKeys.TryGetValue(username, out var entry))
            return false;
        if (entry.PreviousKdf is null && entry.PreviousWrappedMasterKey is null)
            return false;
        entry.PreviousKdf = null;
        entry.PreviousWrappedMasterKey = null;
        return true;
    }

    /// <summary>ユーザーがアクセス権を持つか。</summary>
    public bool HasUserAccess(string username) => UserKeys.ContainsKey(username);

    /// <summary>指定ユーザーでマスター鍵をアンラップ。失敗時 null。</summary>
    public byte[]? UnwrapMasterKey(string username, string password)
        => UnwrapMasterKey(username, password, out _);

    internal byte[]? UnwrapMasterKey(string username, string password, out bool usedPreviousWrap)
    {
        usedPreviousWrap = false;
        if (!Encrypted) return null;
        if (!UserKeys.TryGetValue(username, out var entry)) return null;

        byte[]? unwrapped = TryUnwrapWith(username, password, entry.Kdf, entry.WrappedMasterKey);
        if (unwrapped is not null) return unwrapped;

        // 二相コミット再ラップ中: 旧ラップ（Previous*）でも試す。
        // 全ボリュームの CommitRewrapUser 完了前・完了失敗後に旧パスワードで
        // マウントできることを保証する（KEK 分裂の防止）。
        if (entry.PreviousKdf is not null && entry.PreviousWrappedMasterKey is not null)
        {
            unwrapped = TryUnwrapWith(username, password, entry.PreviousKdf, entry.PreviousWrappedMasterKey);
            usedPreviousWrap = unwrapped is not null;
            return unwrapped;
        }

        return null;
    }

    /// <summary>指定 KDF/ラップでアンラップを試みる。失敗時は null（例外を外出ししない）。</summary>
    private static byte[]? TryUnwrapWith(string username, string password, KdfParams kdf, WrappedKey wrap)
    {
        byte[] kek;
        try
        {
            kek = DeriveKek(username, password, kdf.Salt, kdf.ToKdfSpec());
        }
        catch (ArgumentException)
        {
            // ヘッダの KDF パラメータ不正（仕様範囲外）→ パスワード誤りと同様に扱う
            return null;
        }
        catch (InvalidDataException)
        {
            // ヘッダの Argon2id パラメータが検証上限超（改ざん疑い）
            return null;
        }
        try
        {
            return UnwrapKey(wrap, kek);
        }
        catch (AuthenticationTagMismatchException)
        {
            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
        }
    }

    public void Save(string path)
    {
        string tmp = path + ".tmp";
        using (var fs = File.Create(tmp))
            JsonSerializer.Serialize(fs, this, JsonOptions);
        File.Move(tmp, path, overwrite: true);
    }

    public static VolumeHeader Load(string path)
    {
        using var fs = File.OpenRead(path);
        return JsonSerializer.Deserialize<VolumeHeader>(fs, JsonOptions)
            ?? throw new InvalidDataException("ボリュームヘッダを読み込めません。");
    }
}
