using System.ComponentModel.DataAnnotations;
using CistaNAS.Shared.Crypto;

namespace CistaNAS.Web.Configuration;

/// <summary>
/// CistaNAS 全体の設定。appsettings.json の "CistaNas" セクションにバインドされる。
/// </summary>
public sealed class CistaNasOptions
{
    public const string SectionName = "CistaNas";

    /// <summary>暗号化ボリューム・ジャーナル・ユーザ情報の保存ルート。</summary>
    public string DataRoot { get; set; } = "data";

    public StorageOptions Storage { get; set; } = new();
    public DatabaseOptions Database { get; set; } = new();
    public JwtOptions Jwt { get; set; } = new();
    public AuthOptions Auth { get; set; } = new();
    public VolumeOptions Volume { get; set; } = new();
    public BackupOptions Backup { get; set; } = new();
    public E2eeCatalogCacheOptions E2eeCatalogCache { get; set; } = new();
    public SharingOptions Sharing { get; set; } = new();

    /// <summary>CistaNAS v3 互換暗号形式の設定。既存V3ボリュームの形式は変更しない。</summary>
    public V3Options V3 { get; set; } = new();

    /// <summary>CistaNAS v4 現行暗号形式の設定。V3とは別の保存領域・API・暗号形式を使用する。</summary>
    public V4Options V4 { get; set; } = new();

    /// <summary>
    /// CistaNAS v5 グループ通信暗号の設定。v5 は Camellia をワイヤ上だけで使い、
    /// S3 には内側の E2EE チャンクをそのまま保存する。
    /// </summary>
    public V5Options V5 { get; set; } = new();

    /// <summary>
    /// CistaNAS v7 グループ通信暗号の設定。通信鍵と GroupKey に複合 KEM を使う。
    /// </summary>
    public V7Options V7 { get; set; } = new();

    public V8Options V8 { get; set; } = new();

    public NetworkOptions Network { get; set; } = new();

    /// <summary>CORS で許可するオリジンリスト。空なら CORS ポリシーは適用されない（same-origin のみ）。</summary>
    public List<string> CorsAllowedOrigins { get; set; } = [];

    /// <summary>
    /// 信頼して X-Forwarded-For / X-Forwarded-Proto を受理するリバースプロキシの IP/CIDR 一覧。
    /// ループバックは常に信頼される（同一ホスト上の nginx / Caddy は追加設定不要）。
    /// 設定しない場合、プロキシ背後では RemoteIpAddress がプロキシの IP になり、
    /// IP 単位のレート制限が全利用者で共有される。
    /// </summary>
    public List<string> TrustedProxies { get; set; } = [];

    /// <summary>ストリーミングトークンの TTL（秒）。デフォルト 30 秒。</summary>
    [Range(1, 3600, ErrorMessage = "StreamingTokenTtlSeconds は 1 〜 3600 の範囲で指定してください。")]
    public int StreamingTokenTtlSeconds { get; set; } = 30;
}

/// <summary>Optional cache for personal E2EE catalog listings.</summary>
public sealed class E2eeCatalogCacheOptions
{
    public string Mode { get; set; } = "memory";
    public int TtlMilliseconds { get; set; } = 1000;
    public int MaxEntries { get; set; } = 1000;
    public int MaxBytes { get; set; } = 32 * 1024 * 1024;
    public int MaxEntryBytes { get; set; } = 1024 * 1024;
    public string? RedisConnectionString { get; set; }
    public string RedisKeyPrefix { get; set; } = "cistanas:e2ee-catalog:v1";
}

/// <summary>Opt-in server features that do not activate V8 volumes.</summary>
public sealed class V8Options
{
    public bool EnrollmentEnabled { get; set; }
    public bool ReceiverSlotManagementEnabled { get; set; }
    /// <summary>Mounts the optional vault API; every account still starts disabled.</summary>
    public bool PasswordVaultEnabled { get; set; }
    /// <summary>Stable operator-assigned deployment ID, shared by every node and preserved on recovery.</summary>
    public Guid DeploymentId { get; set; }
    /// <summary>Ordinary local V8 configuration for an existing standard bound deployment.</summary>
    public V8StandardLocalOptions StandardLocal { get; set; } = new();
    /// <summary>Explicitly verify a stopped local V8 pair for stock read-only serving.</summary>
    public V8NormalReadServingOptions NormalReadServing { get; set; } = new();
    /// <summary>Explicit, prepared local writer qualification. Never enables legacy or remote writer routes.</summary>
    public V8NormalLocalWriteServingOptions NormalLocalWriteServing { get; set; } = new();
    /// <summary>Explicit prepared direct HTTPS writer with an exact listening address and host allowlist.</summary>
    public V8NormalLocalWriteServingOptions NormalHttpsWriteServing { get; set; } = new();
    /// <summary>Explicit prepared PostgreSQL/immutable S3 direct HTTPS writer. Default off.</summary>
    public V8NormalLocalWriteServingOptions NormalPostgreSqlWriteServing { get; set; } = new();
    // Isolated first-volume registration only. No file writer claim.
    public V8FirstOwnerCommissionServingOptions FirstOwnerCommissionServing { get; set; } = new();
}

public sealed class V8StandardLocalOptions
{
    // Independent pins are authority input, not a test-mode flag. Previously
    // admitted extensions must match an existing independent owner and the exact
    // closed signed cut; a new owner's enrollment never establishes a pin.
    public List<V8StandardLocalOwnerPin> VolumePins { get; set; } = [];
    public string? BackupRoot { get; set; }
    // Explicit one-time stopped upgrade of the immediately previous slot
    // schema. Must name a complete independent retained standard pair.
    public string? SlotHistoryUpgradeRetainedPair { get; set; }
    public bool SlotHistoryUpgradeConfirmStopped { get; set; }
    public string? SlotHistoryUpgradeResumeIntent { get; set; }
    // Additional signed volumes require explicit verification headroom for the
    // planned retained ceilings. Insufficient headroom disables creation.
    public long? VerificationMaxCiphertextBytes { get; set; }
    public int VerificationTimeoutSeconds { get; set; } = 60;
    public V8StandardLocalFirstSetupOptions FirstSetup { get; set; } = new();
}

public sealed class V8StandardLocalFirstSetupOptions
{
    public bool Enabled { get; set; }
    public bool ConfirmNewLocations { get; set; }
    public bool PreviousWritersStopped { get; set; }
    public int LoopbackPort { get; set; }
    public string CertificatePath { get; set; } = "";
    public string? CertificatePassword { get; set; }
    // Empty in account setup, then independently confirmed before first creation.
    public string OwnerId { get; set; } = "";
    public string OwnerFingerprint { get; set; } = "";
}

public sealed class V8StandardLocalOwnerPin
{
    public Guid VolumeId { get; set; }
    public string OwnerId { get; set; } = "";
    public string OwnerFingerprint { get; set; } = "";
}

public sealed class V8FirstOwnerCommissionServingOptions
{
    public bool Enabled { get; set; }
    public bool PreviousWritersStopped { get; set; }
    public bool CompatibleS3OptIn { get; set; }
    public string OwnerId { get; set; } = "";
    public string OwnerFingerprint { get; set; } = "";
    public string ListenAddress { get; set; } = "";
    public int ListenPort { get; set; }
    public string CertificatePath { get; set; } = "";
    public string? CertificatePassword { get; set; }
}
public sealed class V8NormalReadServingOptions
{
    public bool Enabled { get; set; }
    public string SourcePairDirectory { get; set; } = "";
    public List<V8NormalReadVolumeCut> Volumes { get; set; } = [];
    public long? VerificationMaxCiphertextBytes { get; set; }
    public int VerificationTimeoutSeconds { get; set; } = 60;
}

public sealed class V8NormalLocalWriteServingOptions
{
    public bool Enabled { get; set; }
    public bool PreviousWritersStopped { get; set; }
    // Only the PostgreSQL normal HTTPS mode uses the explicit compatible-S3 proof.
    public bool CompatibleS3OptIn { get; set; }
    // Existing-volume signing/slot/share mutations, only in explicitly prepared PostgreSQL HTTPS mode.
    public bool ExistingVolumeControlPlaneEnabled { get; set; }
    // Opt-in only for an active, verified PostgreSQL writer with existing controls.
    public bool DynamicSignedVolumeCreationEnabled { get; set; }
    // Require a valid owner creation proof for every pinned volume, not only dynamic extensions.
    public bool RequireSignedVolumeCreationProofs { get; set; }
    // Separate prepared PostgreSQL capability; consent remains explicit and per account.
    public bool PasswordVaultControlPlaneEnabled { get; set; }
    // Separate old storage and V8 storage in one verified PostgreSQL host.
    // Disabled until the operator has prepared an exact joint stopped cut.
    public V8MixedLegacyServingOptions MixedLegacy { get; set; } = new();
    public int LoopbackPort { get; set; }
    public string ListenAddress { get; set; } = "";
    public int ListenPort { get; set; }
    public string CertificatePath { get; set; } = "";
    public string? CertificatePassword { get; set; }
    // Explicit retained admission limits for the prepared writer only.
    // They do not grant storage reclamation or change the per-client RAM budget.
    public int MaxRetainedInitialRoots { get; set; } = 4;
    public long MaxInitialFileBytes { get; set; } = 16L * 1024 * 1024;
    // Independent retained encrypted spill-page count for unknown-length G1.
    // This does not raise the mount's dirty plaintext RAM budget.
    public int MaxInitialOverlayCandidates { get; set; } = 16;
    // Strict signed normal writer only; lower historical compatibility defaults stay unchanged.
    public int MaxRetainedDifferentialSaves { get; set; } = 32;
    public int MaxDifferentialChangedChunks { get; set; } = 16;
    public long? MaxRetainedDifferentialChangedBytes { get; set; }
    // Count all retained inline admissions; expiration never refunds a reservation.
    public int MaxRetainedInlineSaves { get; set; } = 16;
    public long? MaxRetainedInlineCiphertextBytes { get; set; }
    // Only immutable owner/deployment/volume/epoch pins are configuration.
    // The current verified revision is read from the durable closed pair.
    public List<V8NormalReadVolumeCut> Volumes { get; set; } = [];
    public long? VerificationMaxCiphertextBytes { get; set; }
    public int VerificationTimeoutSeconds { get; set; } = 60;
}

public sealed class V8MixedLegacyServingOptions
{
    public bool Enabled { get; set; }
    // Storage:BucketOrContainer/PathPrefix remain the existing legacy location.
    public string? V8BucketOrContainer { get; set; }
    public string? V8PathPrefix { get; set; }
    public long? VerificationMaxBytes { get; set; }
    // Existing persisted legacy settings are deployment configuration, not
    // objects. Pin the file explicitly before loading it; mixed HTTP cannot edit it.
    public string? LegacySettingsSha256 { get; set; }
    public int VerificationTimeoutSeconds { get; set; } = 60;
}

public sealed class V8NormalReadVolumeCut
{
    public Guid VolumeId { get; set; }
    public int Epoch { get; set; } = 1;
    public long CatalogRevision { get; set; }
    public string OwnerId { get; set; } = "";
    public string OwnerFingerprint { get; set; } = "";
}

public sealed class NetworkOptions
{
    /// <summary>
    /// https-redirect（本番HTTPをHTTPSへリダイレクト）、http（HTTPを許可）、
    /// proxy（TLS終端は前段プロキシが担当し、アプリはリダイレクトしない）。
    /// </summary>
    public string SchemeMode { get; set; } = "https-redirect";
}

/// <summary>ユーザー/グループDBのプロバイダ設定。</summary>
public sealed class E2eeAuthorityVolumeOptions
{
    public string Name { get; set; } = "";
    public string VolumeId { get; set; } = "";
    public string Epoch { get; set; } = "";
}

public sealed class DatabaseOptions
{
    /// <summary>Explicit stopped, independently verified canonical server password-wrap deployment.
    /// Never implicitly enables or imports legacy password authority.</summary>
    public bool CanonicalServerPasswordWrapsEnabled { get; set; }
    public List<E2eeAuthorityVolumeOptions> E2eeAuthoritativeVolumes { get; set; } = [];
    public bool E2eeManualPairedBackups { get; set; }
    public bool E2eeAutoSelectPreparedCatalogs { get; set; } = true;
    public string? E2eeRehearsalVolume { get; set; }
    public string? E2eeRehearsalVolumeId { get; set; }

    /// <summary>"sqlite" | "postgresql" | "s3" | "azureblob" | "gcs"。</summary>
    public string Provider { get; set; } = "sqlite";

    /// <summary>PostgreSQL: 接続文字列。SQLite: ファイルパス（null なら DataRoot/cista.db）。</summary>
    public string? ConnectionString { get; set; }

    /// <summary>旧サーバーの Data Protection キー XML を読み込むディレクトリ（任意）。</summary>
    public string? LegacyDataProtectionKeysPath { get; set; }

    /// <summary>
    /// PostgreSQL互換DB（CockroachDB等）へ接続を維持するためのクエリ間隔（秒）。
    /// 0 にすると無効。SQLite / オブジェクトストレージDBでは使用しない。
    /// </summary>
    [Range(0, 86400)]
    public int KeepAliveIntervalSeconds { get; set; } = 300;

    /// <summary>s3/azureblob/gcs: バケット/コンテナ名。Storage.BucketOrContainer と同じ。</summary>
    public string? BucketOrContainer { get; set; }

    /// <summary>s3: リージョン。azureblob: 接続文字列。gcs: 未使用。</summary>
    public string? RegionOrConnectionString { get; set; }

    /// <summary>s3: エンドポイント上書き（RustFS 等）。</summary>
    public string? EndpointOverride { get; set; }

    /// <summary>オブジェクトストレージ内の DB ファイルパス（デフォルト "cista.db"）。</summary>
    public string? BlobKey { get; set; }

    /// <summary>クラウド SQLite の定期同期間隔（秒）。失敗時も次の周期で再試行。</summary>
    [Range(1, 3600)]
    public int SyncIntervalSeconds { get; set; } = 30;

    /// <summary>クラウド SQLite 同期失敗を警告ログへ昇格する連続失敗回数。</summary>
    [Range(1, 1000)]
    public int SyncFailureAlertThreshold { get; set; } = 3;

    /// <summary>
    /// 同期失敗・復旧を通知するWebhook URL。未設定ならログと管理APIだけを使用する。
    /// 通知本文にはDB本体や認証情報を含めない。
    /// </summary>
    [Url]
    public string? SyncAlertWebhookUrl { get; set; }

    /// <summary>同期通知Webhookのタイムアウト秒数。</summary>
    [Range(1, 120)]
    public int SyncAlertWebhookTimeoutSeconds { get; set; } = 10;
}

/// <summary>メタデータ保存先のプロバイダ設定。</summary>
public sealed class StorageOptions
{
    /// <summary>"local"（デフォルト）, "s3", "azureblob", "gcs"。</summary>
    public string Provider { get; set; } = "local";

    /// <summary>S3: バケット名。Azure: コンテナ名。GCS: バケット名。</summary>
    public string? BucketOrContainer { get; set; }

    /// <summary>S3: リージョン。Azure: 接続文字列。GCS: 未使用（ADC 使用）。</summary>
    public string? RegionOrConnectionString { get; set; }

    /// <summary>S3: エンドポイント上書き（RustFS, LocalStack 等）。</summary>
    public string? EndpointOverride { get; set; }

    /// <summary>バケット/コンテナ内のプレフィックス（例: "instance-1/"）。</summary>
    public string? PathPrefix { get; set; }

    /// <summary>
    /// S3 分散ロックで使用する条件付きリクエスト。S3 以外のプロバイダーでは不使用。
    /// IDrive e2 など DeleteObject の If-Match 対応が不明なサービスでは、DeleteIfMatch のみ false にできる。
    /// </summary>
    public S3ConditionalRequestOptions S3ConditionalRequests { get; set; } = new();

    /// <summary>Opt in to immutable writes on supported local filesystems or canonical AWS S3 only.</summary>
    public bool EnableImmutableCreate { get; set; }

    /// <summary>Explicitly allow a compatible endpoint to prove the dedicated
    /// canonical admission CAS on one bounded generated probe at startup.
    /// Does not enable V8 immutable writes, and fails closed on any mismatch.</summary>
    public bool CanonicalAdmissionCompatibleEndpointOptIn { get; set; }

    /// <summary>
    /// ローカルデータおよびクラウドSQLite復旧DBのローカルパス。null の場合は DataRoot を使用。
    /// クラウドDBデプロイでは永続ボリュームマウントパス（例: /app/data）を必ず指定。
    /// </summary>
    public string? VolumeDataPath { get; set; }
}

/// <summary>S3 分散ロックの条件付きリクエスト設定。</summary>
public sealed class S3ConditionalRequestOptions
{
    /// <summary>ロック新規取得の PUT に If-None-Match: * を付ける。</summary>
    public bool PutIfNoneMatch { get; set; } = true;

    /// <summary>ロック更新の PUT に現在の ETag を If-Match として付ける。</summary>
    public bool PutIfMatch { get; set; } = true;

    /// <summary>ロック解放・期限切れ削除の DELETE に現在の ETag を If-Match として付ける。</summary>
    public bool DeleteIfMatch { get; set; } = true;
}

public sealed class JwtOptions
{
    public string Issuer { get; set; } = "CistaNAS";
    public string Audience { get; set; } = "CistaNAS";

    /// <summary>
    /// HMAC-SHA256 署名鍵。未設定時は起動ごとにランダム生成（＝再起動で全トークン失効）。
    /// </summary>
    public string? SigningKey { get; set; }

    [Range(1, 1440)]
    public int AccessTokenMinutes { get; set; } = 60;
}

public sealed class AuthOptions
{
    /// <summary>users.json が無い場合に作成する初期管理者名。</summary>
    public string DefaultAdminUser { get; set; } = "admin";

    /// <summary>初期管理者パスワード。未設定時はランダム生成しログへ出力。</summary>
    public string? DefaultAdminPassword { get; set; }

    /// <summary>ログインパスワードハッシュの Argon2id メモリ量（KiB）。既定 64 MiB（RFC 9106 低メモリ推奨ベース）。</summary>
    [Range(8192, 1_048_576)]
    public int Argon2MemoryKiB { get; set; } = 65536;

    /// <summary>ログインパスワードハッシュの Argon2id 時間コスト（パス数）。</summary>
    [Range(1, 32)]
    public int Argon2TimeCost { get; set; } = 4;

    /// <summary>ログインパスワードハッシュの Argon2id 並列度（レーン数）。</summary>
    [Range(1, 16)]
    public int Argon2Parallelism { get; set; } = 4;

    /// <summary>
    /// （レガシー）旧 PBKDF2 ログインハッシュの反復回数。新規ハッシュは Argon2id を使用するため不使用。
    /// 既存の appsettings.json / cista-settings.json との互換のため残置。
    /// </summary>
    [Range(600_000, 10_000_000)]
    public int Pbkdf2Iterations { get; set; } = 600_000;

    /// <summary>
    /// （レガシー）WebDAV Basic 認証ダミーハッシュ用 PBKDF2 反復回数。Argon2id 移行後は不使用。
    /// 既存設定ファイルとの互換のため残置。
    /// </summary>
    [Range(10_000, 600_000)]
    public int WebDavPbkdf2Iterations { get; set; } = 100_000;

    /// <summary>
    /// WebDAV Basic 認証の成功資格情報キャッシュ秒数。Argon2id 検証は 1 回あたり 64 MiB 相当の
    /// メモリを消費するため、同一資格情報でのリクエスト毎の再検証をこの TTL 内では省略する。0 で無効化。
    /// </summary>
    [Range(0, 86400)]
    public int WebDavAuthCacheSeconds { get; set; } = 600;

    /// <summary>
    /// WebDAV のレート制限（1 IP あたりの req/min）。WebDAV は 1 操作で多数のリクエストを
    /// 発行するため、認証エンドポイント（10/min）より大幅に緩い値。下限 60 にクランプ。
    /// </summary>
    [Range(60, 100000)]
    public int WebDavRequestsPerMinute { get; set; } = 600;

    /// <summary>
    /// 一般 REST API（"api" ポリシー、/api/v1 volumes・e2ee 等）のレート制限
    /// （1 IP あたりの req/min）。統合テスト（Aspire）では 1 アプリ・1 IP に全テストクラスが
    /// 直列に大量リクエストを送るため緩和できる。0 で無効化は不可（DoS 対策のため下限 10）。
    /// </summary>
    [Range(10, 100000)]
    public int ApiRateLimitPerMinute { get; set; } = 100;

    /// <summary>
    /// WebDAV Basic 認証の失敗スロットル（1 IP あたり 1 分間の失敗許容回数）。
    /// 超過した IP は Argon2id 検証（1 回あたり 64 MiB 相当のメモリ）を実行せず即座に 401 を返す。
    /// webdav ポリシー（600 req/min）は正常操作用であり、認証失敗への絞りが無いと
    /// Basic 総当たりがログインエンドポイント比 60 倍の速度で攻撃可能だったため追加。0 で無効化。
    /// </summary>
    [Range(0, 100000)]
    public int WebDavFailedAuthLimitPerMinute { get; set; } = 10;

    /// <summary>
    /// JWT の SecurityStamp 検証結果のキャッシュ秒数。既定の 0 では毎回 DB を検証する。
    /// キャッシュは単一プロセスでローカル SQLite を使う場合のオプトイン。PostgreSQL や
    /// クラウド DB では設定値にかかわらずキャッシュを利用しない。
    /// </summary>
    [Range(0, 86400)]
    public int JwtSecurityStampCacheSeconds { get; set; }

    /// <summary>
    /// 認証エンドポイント（ログイン等）のレート制限（1 IP あたり 1 分間の許容リクエスト数）。
    /// "auth" ポリシーの PermitLimit。統合テスト（Aspire）では多数のユーザーを連続作成するため
    /// 緩和できる。0 で無効化は不可（総当たり対策のため下限 10）。
    /// </summary>
    [Range(10, 100000)]
    public int AuthRateLimitPerMinute { get; set; } = 10;
}

/// <summary>サーバー全体の共有機能設定。</summary>
public sealed class SharingOptions
{
    /// <summary>
    /// サーバー全体で共有機能（E2EE 共有・招待・グループ共有・ECDH identity セットアップ）を有効化するか。
    /// false でも revoke 等のセキュリティ操作は常に許可され、private E2EE は影響を受けない。
    /// </summary>
    public bool Enabled { get; set; } = true;
}

public sealed class V3Options
{
    /// <summary>
    /// v3 API の互換性維持用設定。既存のv3ボリュームの形式は変更しない。
    /// </summary>
    public bool Enabled { get; set; } = true;

    /// <summary>v3 の導出コンテキストに固定して含めるインスタンス識別子。</summary>
    public string InstanceId { get; set; } = "cistanas-instance";

    /// <summary>v3 の基底サーバー暗号方式として Camellia-CCM を有効化する。</summary>
    public bool CamelliaCcmValidated { get; set; } = true;

    /// <summary>v3 Shared の基底鍵配送方式として複合 KEM を有効化する。</summary>
    public bool HybridKemValidated { get; set; } = true;

    /// <summary>サーバー側解錠セッションの最大保持時間。</summary>
    [Range(1, 1440)]
    public int UnlockSessionMinutes { get; set; } = 60;

    /// <summary>ServerUserSecret の Data Protection protector 名。</summary>
    public string SecretProtectorPurpose { get; set; } = "CistaNAS/v3/server-user-secret";
}

public sealed class V4Options
{
    /// <summary>v4 API の有効化。現行の新規暗号形式として使用し、既存のv1/v2/v3形式は変更しない。</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>v4 の導出コンテキストに固定して含めるインスタンス識別子。</summary>
    public string InstanceId { get; set; } = "cistanas-instance";

    /// <summary>v4 のサーバー暗号方式として Camellia-256-CCM を有効化する。</summary>
    public bool CamelliaCcmValidated { get; set; } = true;

    /// <summary>v4 Shared の鍵配送方式として複合KEMを有効化する。</summary>
    public bool HybridKemValidated { get; set; } = true;

    /// <summary>サーバー側解錠セッションの最大保持時間。</summary>
    [Range(1, 1440)]
    public int UnlockSessionMinutes { get; set; } = 60;

    /// <summary>ServerUserSecret の Data Protection protector 名。</summary>
    public string SecretProtectorPurpose { get; set; } = "CistaNAS/v4/server-user-secret";
}

public sealed class V5Options
{
    public int MaxConcurrentTransfers { get; set; } = 2;
    /// <summary>v5 転送が使用できるサーバー側の総メモリ予算（MiB）。</summary>
    public int MaxTransferMemoryMiB { get; set; } = 512;
    public int TransferWaitSeconds { get; set; } = 5;
    public int TransferTimeoutSeconds { get; set; } = 120;
    public string? RestoreId { get; set; }

    /// <summary>v5 グループ通信暗号 API の有効化。</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>v5 のグループ通信ラッパーとして Camellia-256-CCM を有効化する。</summary>
    public bool CamelliaCcmValidated { get; set; } = true;

    /// <summary>グループ通信鍵をサーバー側で保護して保存する Data Protection purpose。</summary>
    public string SecretProtectorPurpose { get; set; } = "CistaNAS/v5/group-transport-key";
}

public sealed class V7Options
{
    public int MaxConcurrentTransfers { get; set; } = 2;
    /// <summary>v7 転送が使用できるサーバー側の総メモリ予算（MiB）。</summary>
    public int MaxTransferMemoryMiB { get; set; } = 512;
    public int TransferWaitSeconds { get; set; } = 5;
    public int TransferTimeoutSeconds { get; set; } = 120;
    public string? RestoreId { get; set; }

    /// <summary>v7 グループ通信暗号 API の有効化。</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>v7 のワイヤ暗号として Camellia-256-CCM を有効化する。</summary>
    public bool CamelliaCcmValidated { get; set; } = true;

    /// <summary>グループ通信鍵をサーバー側で保護して保存する Data Protection purpose。</summary>
    public string SecretProtectorPurpose { get; set; } = "CistaNAS/v7/group-transport-key";
}

public sealed class VolumeOptions
{
    /// <summary>AES-XTS のデータユニット(セクタ)サイズ。16 の倍数であること。</summary>
    [Range(512, 4096)]
    public int SectorSize { get; set; } = 4096;

    /// <summary>
    /// 新規ボリュームの KDF 種別。"argon2id"（Argon2id+PBKDF2 合成、既定）or "argon2id-raw"（Argon2id 単独）。
    /// ヘッダに永続化されるため、変更しても既存ボリュームの検証には影響しない。
    /// </summary>
    public string KdfAlgorithm { get; set; } = KdfSpec.Argon2id;

    /// <summary>
    /// ボリュームパスワードからの鍵導出のうち後段 PBKDF2 の反復数。
    /// KdfAlgorithm == "argon2id"（合成）のときのみ使用（"argon2id-raw" では不使用）。
    /// ヘッダに永続化されるため、変更しても既存ボリュームの検証には影響しない。
    /// </summary>
    [Range(600_000, 10_000_000)]
    public int KdfIterations { get; set; } = 600_000;

    /// <summary>新規ボリュームの Argon2id 前段メモリ量（KiB）。既定 64 MiB。</summary>
    [Range(8192, 1_048_576)]
    public int KdfMemoryKiB { get; set; } = 65536;

    /// <summary>新規ボリュームの Argon2id 前段パス数（t）。</summary>
    [Range(1, 32)]
    public int KdfTimeCost { get; set; } = 4;

    /// <summary>新規ボリュームの Argon2id 前段並列度。</summary>
    [Range(1, 16)]
    public int KdfParallelism { get; set; } = 4;

    /// <summary>新規ボリューム作成時にヘッダへ永続化する KDF スペック。</summary>
    public KdfSpec ToKdfSpec() =>
        string.Equals(KdfAlgorithm, KdfSpec.Argon2idRaw, StringComparison.Ordinal)
            ? new KdfSpec(KdfSpec.Argon2idRaw, 0, KdfMemoryKiB, KdfParallelism, KdfTimeCost)
            : new KdfSpec(KdfSpec.Argon2id, KdfIterations, KdfMemoryKiB, KdfParallelism, KdfTimeCost);

    /// <summary>新規ボリューム作成時のデフォルト暗号化モード。"server" | "e2ee" | "none"。</summary>
    public string DefaultEncryptionMode { get; set; } = "server";

    /// <summary>E2EE ボリュームのデフォルトチャンクサイズ（バイト）。</summary>
    [Range(65536, 16777216)]
    public int E2eeChunkSize { get; set; } = 1048576;

    /// <summary>チャンクストレージモード。"local" は常に volume.dat、"auto" は S3 provider 使用時にチャンクモード。</summary>
    public string ChunkStorage { get; set; } = "local";

    /// <summary>チャンクモード時のサーバー側チャンクサイズ（バイト）。4 MiB デフォルト。</summary>
    [Range(1048576, 67108864)]
    public int ServerChunkSize { get; set; } = 4194304;

    /// <summary>
    /// 未参照チャンクをGC候補として保持する時間。短時間の応答喪失や再試行中に
    /// 新世代を回収しないため、既定は24時間。
    /// </summary>
    [Range(1, 8760)]
    public int ChunkGcHoldHours { get; set; } = 24;

    /// <summary>孤児チャンクGCの定期実行間隔（分）。</summary>
    [Range(1, 10080)]
    public int ChunkGcIntervalMinutes { get; set; } = 60;

    /// <summary>孤児チャンクGCの自動実行。falseの場合は管理者APIからのみ実行する。</summary>
    public bool ChunkGcEnabled { get; set; } = true;

    /// <summary>チャンク整合性監査の定期実行間隔（分）。</summary>
    [Range(1, 10080)]
    public int IntegrityAuditIntervalMinutes { get; set; } = 15;

    /// <summary>1回のバックグラウンド監査で検査するファイル数。</summary>
    [Range(1, 10000)]
    public int IntegrityAuditBatchSize { get; set; } = 32;

    /// <summary>
    /// 1 ファイルの最大サイズ（バイト）。UPLOAD（全体 PUT）と PATCH（差分書き込み）の
    /// offset + 長さ に対して検査する。PATCH の巨大 offset によるディスク枯渇
    /// （sparse 埋めで大量 I/O）を防ぐ上限。既定 1 TiB。
    /// </summary>
    [Range(1, 1L << 50)]
    public long MaxFileSizeBytes { get; set; } = 1L << 40;
}

/// <summary>保存オブジェクトの世代管理付き自動バックアップ設定。</summary>
public sealed class BackupOptions
{
    /// <summary>バックグラウンド自動バックアップを有効にする。</summary>
    public bool Enabled { get; set; }

    /// <summary>
    /// バックアップ先。相対パスは DataRoot 基準、絶対パスはそのまま使用する。
    /// 実運用では別ディスク・別マウントを指定する。
    /// </summary>
    public string? DestinationPath { get; set; }

    /// <summary>自動バックアップの実行間隔（時間）。</summary>
    [Range(1, 8760)]
    public int IntervalHours { get; set; } = 24;

    /// <summary>保持する完成済みバックアップ世代数。</summary>
    [Range(1, 1000)]
    public int RetentionCount { get; set; } = 7;

    /// <summary>SQLite の整合スナップショットをバックアップへ含める。</summary>
    public bool IncludeDatabase { get; set; } = true;

    /// <summary>書き込み後に各ファイルをSHA-256で読み返して検証する。</summary>
    public bool VerifyAfterWrite { get; set; } = true;
}
