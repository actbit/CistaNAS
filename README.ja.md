# CistaNAS

> 🌐 [English](./README.md) | 日本語

暗号化 NAS アプリケーション。.NET 10 + ASP.NET Core + Blazor Interactive Server rendering で構築。

ボリューム単位の暗号化（サーバー暗号化 AES-XTS / E2EE AES-256-GCM）、マルチユーザー鍵管理、ジャーナリング、メディアストリーミング、WebDAV、Dokan.NET クライアント対応。

## 機能

- **ボリューム暗号化** — AES-XTS (IEEE 1619) によるセクタ単位の透過暗号化。暗号化なしのボリュームも作成可能
- **チャンクベースストレージ** — volume.dat を S3/R2 等にチャンク分割保存。VPS のローカルディスクを不要に。サーバー暗号化・E2EE 両対応
- **E2EE（エンドツーエンド暗号化）** — クライアント側 AES-256-GCM チャンク暗号化。サーバーは暗号化済みデータのみを保持し、平文にアクセス不可
- **マルチユーザー鍵管理** — ユーザーごとに独立した Argon2id+PBKDF2 → KEK でマスターキーをラップ。パスワード変更時は対象ユーザーのエントリのみ再ラップ
- **共有ボリューム** — オーナーが他ユーザーにアクセス権を付与・取り消し可能。グループ単位のアクセス制御にも対応
- **メディアストリーミング** — ブラウザでの動画再生・写真プレビュー。通常ボリュームは HTTP Range 要求でシーク対応、E2EE ボリュームはチャンク単位の Blob URL プレビュー
- **クライアント対応** — ブラウザ (Blazor + Web Crypto API)、Windows (Dokan.NET 仮想ファイルシステム)、Android、WebDAV (rclone / RCX)
- **組み込みViewer** — Windowsはマウント済みボリュームの画像・テキストをRAMで表示。Androidは画像・テキスト・動画・音声・PDF（PDFはAndroid 8以降）に対応し、暗号化チャンクまたはHTTP Rangeを必要な範囲だけ読み込む。復号ファイルのキャッシュや外部アプリへの共有は行わない
- **ジャーナリング** — 書き込み操作のクラッシュリカバリ
- **CistaNAS v3 暗号形式（非推奨）** — 既存v3データの互換用API。新規機能は追加しない
- **CistaNAS v4 暗号形式（非推奨）** — 既存v4データの互換用API。サーバー側外側層にCamellia-256-CCMを採用し、新規機能は追加しない
- **CistaNAS v5 グループ通信形式** — Camellia-256-CCMをクライアント–サーバー間のグループ通信ラッパーとして使用し、S3には内側のE2EEチャンクをそのまま保存
- **WebDAV** — 外部クライアントから直接アクセス可能
- **REST API** — `/api/v1` にボリューム・ファイル・認証・E2EE・ストリーミングエンドポイントを提供
- **セットアップウィザード** — 初回起動時に管理者ユーザーを作成
- **クラウド対応** — コンテナ化（Docker）+ クラウドストレージ（S3 / Azure Blob / GCS）+ Kubernetes マニフェスト

## ソリューション構成

| プロジェクト | 役割 |
|---|---|
| `CistaNAS.AppHost` | .NET Aspire オーケストレーション |
| `CistaNAS.Web` | Blazor WebUI + REST API + WebDAV（単一プロセス） |
| `CistaNAS.Client` | Dokan.NET Windows 仮想ファイルシステムクライアント |
| `CistaNAS.Mobile.Core` | Androidのロジック・ストリーミング読み取り（UI非依存） |
| `CistaNAS.Mobile` | 組み込みViewerを備えるAndroidクライアント |
| `CistaNAS.ServiceDefaults` | Aspire 共通設定（テレメトリ・ヘルスチェック） |
| `CistaNAS.Tests` | xUnit テスト (181 tests) |

## ストレージプロバイダ

メタデータ（ボリュームヘッダ、カタログ、ジャーナル）の保存先を切り替え可能。ユーザー・グループ情報は DB（SQLite / PostgreSQL）に保存。

### ボリュームデータの配置

| ストレージモード | volume.dat の配置 | 対象 |
|---|---|---|
| `local`（デフォルト） | ローカルディスク | AES-XTS ランダムアクセスに最適 |
| `chunk` | S3/R2 にチャンク分割保存 | VPS のローカルディスク不要。Range 対応ストリーミング |

`ChunkStorage: "auto"` 設定時は、S3/R2 等のクラウドストレージプロバイダ使用時に自動的にチャンクモードに切り替わる。

| プロバイダ | 設定値 | メタデータ保存先 |
|---|---|---|
| `local`（デフォルト） | `local` | ローカルファイルシステム（`DataRoot`） |
| S3 / RustFS | `s3` | AWS S3 または S3 互換（RustFS / LocalStack） |
| Azure Blob | `azureblob` | Azure Blob Storage |
| GCS | `gcs` | Google Cloud Storage（ADC 認証） |

## アーキテクチャ

```
Pages (Blazor) / API Endpoints / WebDAV Handler
  └ リクエスト受付・レスポンス返却
Services
  └ ビジネスロジック
      VolumeService          ボリューム作成・マウント・ロック・アクセス管理 (Singleton)
      FileService            ファイル CRUD・一覧・チャンクストレージ対応 (Scoped)
      E2eeFileService        E2EE ボリュームのカタログ・チャンク管理 (Scoped)
      StreamingTokenService  メディアストリーミング用短命トークン (Singleton)
      JournalService         ジャーナル記録・復旧 (Scoped)
      AuthService            認証・JWT 発行 (Scoped)
      AccountService         ユーザー管理 (Scoped) — ASP.NET Core Identity ラップ
      GroupService           グループ管理 (Scoped) — EF Core 使用
      InvitationService      招待コード管理 (Singleton)
Crypto / Volume / Journal
  └ 低レベル実装
      AesXtsStream           AES-XTS seekable ストリーム（ローカル volume.dat 用）
      AesXtsTransform        AES-XTS バッファ単位変換（チャンク暗号化用）
      ChunkEncryptor         チャンク単位 AES-XTS 暗号化/復号ヘルパー
      E2eeCrypto             AES-256-GCM チャンク暗号化 (Client)
      PasswordHasher         ASP.NET Identity パスワードハッシュ（旧 PBKDF2 互換）
      KeyDerivation          Argon2id + PBKDF2 合成 KEK 導出 (RFC 9106)
Storage
  └ ストレージ抽象
      IStorageProvider       メタデータ保存先（local / S3 / Azure Blob / GCS）
      IChunkStore            チャンクベースオブジェクトストレージ（チャンクモード用）
      S3ChunkStore           IStorageProvider に委譲するチャンクストア実装
Helpers
  └ MediaHelper             MIMEタイプ判定・メディア種別判定
```

## 前提

- .NET 10 SDK
- Dokan ドライバ（Dokan.NET クライアントを使用する場合）

## 実行

```bash
dotnet run --project CistaNAS.AppHost
```

初回起動時は `/setup` にリダイレクトされ、管理者ユーザーの作成を求められる。

### RustFS（S3 互換ストレージ）付きで起動

環境変数 `ENABLE_RUSTFS=true` で Aspire が RustFS コンテナを起動し、webfrontend を S3 バックエンドに自動切替します。デフォルト（未設定）は local ストレージで本番影響なし。

Dockerが必要です。初回は公式コミュニティイメージ
[`rustfs/rustfs:1.0.7`](https://github.com/rustfs/rustfs) を Aspire が取得します。別の固定タグや
プライベートイメージを使う場合は、AppHost または統合テストの起動前に `RUSTFS_IMAGE` を設定します。

```bash
# 環境変数で指定
ENABLE_RUSTFS=true dotnet run --project CistaNAS.AppHost

# またはコマンドライン引数で
dotnet run --project CistaNAS.AppHost -- --ENABLE_RUSTFS true
```

RustFSコンソールはAspireダッシュボードに表示されるエンドポイントから開きます（認証: `cistanas-dev-admin` / `cistanas-dev-secret-2026`）。信頼できないネットワークへ公開する前に、`RUSTFS_ACCESS_KEY` と `RUSTFS_SECRET_KEY` で開発用認証情報を変更してください。

通常のAppHost起動ではDockerボリューム `rustfs-data` を保持します。統合テストではこのマウントを外し、
使い捨てのコンテナ領域を利用して、開始時にバケットが空であることを確認します。すでに `rustfs-data` に
残っている過去のテストデータは自動変換されません。既存データを引き継ぐ場合は、切替前にS3 API経由で
オブジェクトを移行してください。`rustfs-data` 内のデータは更新によって削除しません。
テストごとのランダムな識別子でコンテナにラベルを付け、終了時にそのテストのコンテナと匿名ボリュームを
回収します。Aspireがセッション用コンテナを残す場合も、このラベルに一致するものだけを削除します。

### 個別起動（Aspire なし）

```bash
dotnet run --project CistaNAS.Web
```

### Dokan.NET クライアント

```bash
dotnet run --project CistaNAS.Client -- <serverUrl> <username> <password> <mountPoint> [volumeName]

# 例
dotnet run --project CistaNAS.Client -- https://localhost:5001 admin mypassword Z: my-e2ee-vol
```

## 設定

`appsettings.json` の `CistaNas` セクションで設定する。

```json
{
  "CistaNas": {
    "DataRoot": "data",
    "Database": {
      "Provider": "sqlite",
      "ConnectionString": null,
      "KeepAliveIntervalSeconds": 300,
      "BucketOrContainer": null,
      "RegionOrConnectionString": null,
      "EndpointOverride": null,
      "BlobKey": "cista.db"
    },
    "Storage": {
      "Provider": "local",
      "BucketOrContainer": null,
      "RegionOrConnectionString": null,
      "EndpointOverride": null,
      "PathPrefix": null,
      "S3ConditionalRequests": {
        "PutIfNoneMatch": true,
        "PutIfMatch": true,
        "DeleteIfMatch": true
      },
      "VolumeDataPath": null
    },
    "Network": {
      "SchemeMode": "https-redirect"
    },
    "Jwt": {
      "Issuer": "CistaNAS",
      "Audience": "CistaNAS",
      "SigningKey": null,
      "AccessTokenMinutes": 60
    },
    "Auth": {
      "Pbkdf2Iterations": 210000
    },
    "V3": {
      "Enabled": true,
      "InstanceId": "cistanas-instance",
      "CamelliaCcmValidated": true,
      "HybridKemValidated": true,
      "UnlockSessionMinutes": 60,
      "SecretProtectorPurpose": "CistaNAS/v3/server-user-secret"
    },
    "V4": {
      "Enabled": true,
      "InstanceId": "cistanas-instance",
      "CamelliaCcmValidated": true,
      "HybridKemValidated": true,
      "UnlockSessionMinutes": 60,
      "SecretProtectorPurpose": "CistaNAS/v4/server-user-secret"
    },
    "V5": {
      "Enabled": true,
      "CamelliaCcmValidated": true,
      "SecretProtectorPurpose": "CistaNAS/v5/group-transport-key"
    },
    "Volume": {
      "SectorSize": 4096,
      "KdfAlgorithm": "argon2id",
      "KdfIterations": 600000,
      "DefaultEncryptionMode": "server",
      "E2eeChunkSize": 1048576,
      "ChunkStorage": "local",
      "ServerChunkSize": 4194304
    },
    "Backup": {
      "Enabled": false,
      "DestinationPath": "/mnt/cistanas-backup",
      "IntervalHours": 24,
      "RetentionCount": 7,
      "IncludeDatabase": true,
      "VerifyAfterWrite": true
    }
  }
}
```

| 項目 | 説明 |
|---|---|
| `DataRoot` | ローカルモード時のデータ保存先 |
| `Database:Provider` | `"sqlite"` / `"postgresql"` / `"s3"` / `"azureblob"` / `"gcs"` |
| `Database:ConnectionString` | PostgreSQL: 接続文字列。SQLite: ファイルパス（null なら `DataRoot/cista.db`） |
| `Database:KeepAliveIntervalSeconds` | CockroachDB など PostgreSQL 互換DBへ `SELECT 1` を送る間隔（秒、デフォルト300秒）。`0` で無効 |
| `Database:BucketOrContainer` | S3/Blob/GCS: バケット/コンテナ名 |
| `Database:RegionOrConnectionString` | S3: リージョン、Azure: 接続文字列 |
| `Database:EndpointOverride` | S3: エンドポイント上書き（RustFS 等のS3互換サービス用） |
| `Database:BlobKey` | オブジェクトストレージ内の DB ファイルパス（デフォルト `cista.db`） |
| `Storage:Provider` | `"local"` / `"s3"` / `"azureblob"` / `"gcs"` |
| `Storage:BucketOrContainer` | S3: バケット名、Azure: コンテナ名、GCS: バケット名 |
| `Storage:RegionOrConnectionString` | S3: リージョン、Azure: 接続文字列 |
| `Storage:EndpointOverride` | S3: エンドポイント上書き（RustFS / LocalStack 用） |
| `Storage:PathPrefix` | バケット/コンテナ内のパスプレフィックス |
| `Storage:S3ConditionalRequests:PutIfNoneMatch` | S3 ロック取得時の `PUT If-None-Match: *`。デフォルト `true` |
| `Storage:S3ConditionalRequests:PutIfMatch` | S3 ロック更新時の `PUT If-Match: ETag`。デフォルト `true` |
| `Storage:S3ConditionalRequests:DeleteIfMatch` | S3 ロック解放・期限切れ削除時の `DELETE If-Match: ETag`。デフォルト `true`。対応が不明なS3互換サービスでは `false` |
| `Storage:VolumeDataPath` | ローカルデータ / クラウドSQLite復旧DBのパス（K8sではPVマウントパス）。未設定時は `DataRoot` |
| `Network:SchemeMode` | `https-redirect` / `proxy`（Cloudflare等） / `http`（閉域のみ） |
| `TrustedProxies` | `X-Forwarded-*` を信頼するプロキシのIP/CIDR。実際のプロキシ範囲だけ指定 |
| `Jwt:SigningKey` | 未設定時は起動ごとにランダム生成（再起動でトークン失効） |
| `Jwt:AccessTokenMinutes` | アクセストークンの有効期限（分） |
| `Auth:Argon2MemoryKiB` | ログインハッシュの Argon2id メモリ量 KiB（デフォルト 65,536 = 64 MiB） |
| `Auth:Argon2TimeCost` | ログインハッシュの Argon2id パス数（デフォルト 4） |
| `Auth:Argon2Parallelism` | ログインハッシュの Argon2id 並列度（デフォルト 4） |
| `Auth:Pbkdf2Iterations` | （レガシー）旧パスワードハッシュの PBKDF2 反復回数。新規ハッシュは Argon2id |
| `V3:Enabled` | 非推奨のv3互換APIを有効化（デフォルト `true`）。既存v3ボリュームは従来形式を維持 |
| `V3:InstanceId` | v3 の鍵導出・関連データに結合するインスタンス識別子 |
| `V3:CamelliaCcmValidated` | v3 のサーバー側 Camellia-CCM を有効化（デフォルト `true`） |
| `V3:HybridKemValidated` | v3 Shared の複合 KEM を有効化（デフォルト `true`） |
| `V3:UnlockSessionMinutes` | v3 サーバー解錠セッションの最大保持時間（デフォルト60分） |
| `V4:Enabled` | 非推奨のv4互換APIとCamellia-CCM形式を有効化（デフォルト `true`） |
| `V4:InstanceId` | v4 の鍵導出・関連データに結合するインスタンス識別子 |
| `V4:CamelliaCcmValidated` | v4 のサーバー側 Camellia-256-CCM を有効化（デフォルト `true`） |
| `V4:HybridKemValidated` | v4 Shared の複合 KEM を有効化（デフォルト `true`） |
| `V4:UnlockSessionMinutes` | v4 サーバー解錠セッションの最大保持時間（デフォルト60分） |
| `V5:Enabled` | v5 グループ通信APIを有効化（デフォルト `true`） |
| `V5:MaxConcurrentTransfers` | サーバープロセスあたりの同時チャンク転送数（既定 2） |
| `V5:MaxTransferMemoryMiB` | サーバー側v5転送メモリ予算（MiB、既定 512、最小 256） |
| `V5:TransferWaitSeconds` | 転送枠の待機上限（既定 5 秒） |
| `V5:TransferTimeoutSeconds` | 本文の送受信を含む転送期限（既定 120 秒） |
| `V5:RestoreId` | 復元時に全ノードで共有する外部管理の GUID |
| `V5:CamelliaCcmValidated` | v5 クライアント–サーバー間 Camellia-256-CCM を有効化（デフォルト `true`） |
| `V5:SecretProtectorPurpose` | v5 グループ通信鍵をサーバー側で保護するData Protection purpose |
| `V6:Enabled` | v6 ハイブリッドKEMグループ通信APIを有効化（デフォルト `true`） |
| `V6:MaxConcurrentTransfers` | サーバープロセスあたりのv6同時チャンク転送数（既定 2） |
| `V6:MaxTransferMemoryMiB` | サーバー側v6転送メモリ予算（MiB、既定 512、最小 256） |
| `V6:TransferWaitSeconds` | v6転送枠の待機上限（既定 5 秒） |
| `V6:TransferTimeoutSeconds` | 本文の読み書きを含むv6転送期限（既定 120 秒） |
| `V6:RestoreId` | v6復元時に全ノードで共有する外部管理のGUID |
| `V6:CamelliaCcmValidated` | v6クライアント–サーバー間 Camellia-256-CCM を有効化（デフォルト `true`） |
| `V6:SecretProtectorPurpose` | v6グループ通信鍵をサーバー側で保護するData Protection purpose |
| `Volume:SectorSize` | 旧AES-XTS互換用のセクタサイズ（16 の倍数）。新規サーバー暗号化は認証付きチャンク方式 |
| `Volume:KdfAlgorithm` | KEK 導出アルゴリズム: `argon2id`（Argon2id+PBKDF2 合成、デフォルト）or `argon2id-raw`（Argon2id 単独、RFC 9106 標準構成） |
| `Volume:KdfMemoryKiB` | KEK 導出の Argon2id メモリ量 KiB（デフォルト 65,536 = 64 MiB） |
| `Volume:KdfTimeCost` | KEK 導出の Argon2id パス数（デフォルト 4） |
| `Volume:KdfParallelism` | KEK 導出の Argon2id 並列度（デフォルト 4） |
| `Volume:KdfIterations` | KEK 導出の後段 PBKDF2 反復回数（デフォルト 600,000。`Volume:KdfAlgorithm` = `argon2id-raw` 時は不使用） |
| `Volume:DefaultEncryptionMode` | デフォルト暗号化モード（`server` / `e2ee` / `none`） |
| `Volume:E2eeChunkSize` | E2EE チャンクサイズ（バイト、デフォルト 1 MiB） |
| `Volume:ChunkStorage` | チャンクストレージモード（暗号化ボリュームは常に認証付きチャンク、`auto` はS3等の平文ボリュームにも適用） |
| `Volume:ServerChunkSize` | チャンクモード時のサーバー側チャンクサイズ（バイト、デフォルト 4 MiB） |
| `Volume:ChunkGcHoldHours` | 孤児チャンクを削除候補として保持する時間（デフォルト24時間） |
| `Volume:ChunkGcIntervalMinutes` | 自動孤児チャンクGCの間隔（分、デフォルト60分） |
| `Volume:ChunkGcEnabled` | 自動孤児チャンクGC（デフォルト有効）。無効時も所有者APIから手動実行可能 |
| `Volume:IntegrityAuditIntervalMinutes` | バックグラウンド整合性監査の間隔（分、デフォルト15分） |
| `Volume:IntegrityAuditBatchSize` | 1周期あたりに検査するファイル数（デフォルト32） |
| `Backup:Enabled` | 世代管理付き自動バックアップ（デフォルト無効） |
| `Backup:DestinationPath` | バックアップ先。相対パスは `DataRoot` 基準。別ディスク／別マウントを推奨 |
| `Backup:IntervalHours` | 自動バックアップの間隔（時間、デフォルト24） |
| `Backup:RetentionCount` | 保持する完成済み世代数（デフォルト7） |
| `Backup:IncludeDatabase` | SQLiteの整合スナップショットを含める（デフォルトtrue）。PostgreSQLは別途 `pg_dump` が必要 |
| `Backup:VerifyAfterWrite` | 保存後にSHA-256で読み返し検証する（デフォルトtrue） |
| `Database:SyncFailureAlertThreshold` | クラウドSQLite同期の連続失敗を警告する回数（デフォルト3回） |
| `Database:SyncAlertWebhookUrl` | クラウドSQLiteの失敗・復旧を通知するHTTP(S)エンドポイント（任意） |
| `Database:SyncAlertWebhookTimeoutSeconds` | 通知Webhookのタイムアウト（秒、デフォルト10秒） |

### 自動バックアップ

`Backup:Enabled=true` と `Backup:DestinationPath` を設定すると、サーバー起動後に
定期的なバックアップを開始します。管理者の設定画面から状態確認と手動実行もできます。
各世代は一時ディレクトリへ作成してから原子的に公開され、保存オブジェクトのSHA-256と
manifestを含みます。SQLiteは実行中にファイルを直接コピーせず、WALを含むSQLite backup API
で整合スナップショットを作成します。

バックアップ先を `DataRoot` 配下に置くこともできますが、同じディスクの故障には耐えません。
本番では別ディスク、別マウント、または別ホストへ保存してください。PostgreSQLのデータベース
本体はアプリのバックアップに含まれないため、`pg_dump` 等を別途定期実行してください。

現在の自動バックアップはハッシュ検証を行いますが、パリティ／Reed–Solomon等の容量を消費する
誤り訂正符号は有効化していません。誤り訂正を追加する場合は、容量オーバーヘッドを選べる
オプション機能としてバックアップ世代単位に導入する方針です。

## 暗号化の仕組み

### サーバー暗号化（AES-XTS）

```
ログインパスワード
  └ Argon2id(password, SHA256(username) || salt, t=4, m=64MiB, p=4)   [RFC 9106]
      └ PBKDF2-SHA256(argon2out, SHA256(username) || salt, 600,000) → KEK
          └ AES-256-GCM でマスターキーをアンラップ
          └ マスターキー (64B) で AES-XTS ボリュームデータを暗号/復号
```

`Volume:KdfAlgorithm = "argon2id-raw"` にすると新規ボリューム作成時の KDF が Argon2id 単独
（`KEK = Argon2id(...)` をそのまま使用、PBKDF2 後段なし）になります。KDF 種別はボリューム
ヘッダごとに永続化されるため、既存ボリュームはどちらの設定でも元の導出方式のまま動作します。

#### ローカルモード（volume.dat）

AES-XTS Stream を seekable に透過し、volume.dat に直接暗号化データを書き込む。

#### チャンクモード（S3/R2）

```
Upload → ファイルをチャンク分割（4 MiB デフォルト）
       → 各チャンクを AES-XTS で暗号化（nonce = chunkIndex × sectorsPerChunk）
       → IChunkStore → S3 PUT "{volume}/chunks/{file}/{index}"

Download → S3 GET → ChunkedReadStream（Seekable + Range 対応）
         → 遅延取得 + チャンク単位復号（1チャンク分のみメモリに保持）
```

- チャンク間の nonce 一意性: `firstSectorIndex = chunkIndex × (chunkSize / sectorSize)`
- ボリューム全体でセクタインデックスが重複しないため、ストリームモードと互換
- E2EE ボリュームのチャンクモードでは暗号化済み blob をそのまま S3 に保存（サーバー側暗号化不要）

### E2EE（エンドツーエンド暗号化）

```
ユーザーパスワード
  └ Argon2id(password, SHA256(username) || salt, t=4, m=64MiB, p=4)   [RFC 9106]
      └ PBKDF2-SHA256(argon2out, SHA256(username) || salt, 600,000) → KEK (32B)
          └ AES-256-GCM でマスターキーを wrap/unwrap
          └ マスターキー (32B) はクライアント側でのみ生成・保持

ファイルごと:
  HKDF-SHA256(masterKey, fileSalt, "cista-file-key") → FileKey (32B)
    └ チャンクごと:
        Nonce = CSPRNG でチャンクごとに生成した 12 バイト
        AES-256-GCM(plaintext, nonce, AAD=chunkIndex || revision) → Ciphertext + Tag
```

#### チャンク形式

```
チャンク 0: [FileSalt (16B)] [Nonce (12B)] [Ciphertext] [Tag (16B)]
チャンク N: [Nonce (12B)] [Ciphertext] [Tag (16B)]
```

- チャンクサイズ: 1 MiB（設定可能）
- ストリーミング対応: チャンク単位で読み書き可能
- ファイル名も AES-256-GCM で暗号化（Base64 エンコード）

#### E2EE のセキュリティ特性

- **マスターキーはクライアントでのみ生成**され、サーバーには送信されない
- **チャンクごとにランダム nonce を保存** — 再暗号化・差分更新でも nonce 再利用を防止
- **認証タグ付き暗号化** — AES-256-GCM / ChaCha20-Poly1305 で完全性保証
- **サーバー侵害でも安全** — 暗号化済みデータとラップ済み鍵しか漏洩しない
- **パスワード紛失時は復旧不可能** — クライアント側でのみ鍵を保持

### E2EE共有解除の保証と制限

共有解除後はサーバーへのアクセスを拒否し、共有v2では残るメンバー向けに新しいGroupKeyを発行します。
**ファイル鍵の再ラップはDEKの交換ではありません。** 既存ファイルのDEKは同じなので、旧メンバーが
DEK（または旧GroupKeyと旧ラップ）を保存していた場合、別経路で入手した更新後の暗号文も復号できます。
epochやAADの変更だけでは、このアクセスを防げません。過去に取得した平文・暗号文も取り消せません。

更新後の内容を旧メンバーから暗号学的に分離するには、**新しいファイルID・ランダムなDEK・ソルト**で
全体を再暗号化し、保存完了と内容確認の後に元ファイルを削除する必要があります。ブラウザー・Androidの
組み込みアップロードは新しいファイルを作成しますが、Dokanで既存ファイルを編集してもDEKは交換されません。
旧v1形式では公開ソルトと同じマスターキーからファイル鍵を導出するため、マスターキーを保持する旧メンバーは
新規アップロードも復号できます。置換ファイルをアップロードする前に共有v2への移行が必要です。
既存ファイルのDEKを自動かつ原子的に交換する機能は未実装です。APIのrevokeだけではGroupKeyも交換されません。

### CistaNAS v3（暗号形式 v3）

CistaNAS v3は非推奨で、既存v3データの互換用形式としてのみ保持します。新規v3ボリュームは
作成せず、通常ボリュームはv1、グループボリュームはv5またはv6を使用してください。v3とv4は保存領域・
プロトコル識別子を分離しており、旧形式のマイグレーションや形式間の自動フォールバックは行いません。

v3はパスワードだけを起点に、用途別に分離した鍵を導出します。クライアント固有のSecretを
永続保存せず、ログイン認証と暗号解錠を分離します。

```
パスワード
  └ Argon2id v1.3 → HKDF-SHA512
      ├ AuthenticationKey       → ログイン資格情報の検証
      ├ ClientUnlockKey         → E2EE VolumeKey → ファイルごとの ClientFileDEK
      │                            └ ChaCha20-Poly1305（内側）
      └ ServerUnlockKey         → サーバー側 ServerUserSecret → ServerVolumeKey
                                   └ ServerFileDEK → Camellia-256-CCM（外側）
```

- E2EEとサーバー側のボリューム鍵は独立したCSPRNGで生成する256bit鍵
- ファイル鍵はファイルごとに独立し、各層でランダム96bit nonceと128bitタグを使用
- チャンクと鍵ラップのAADに、インスタンス、ボリューム、ユーザー／ファイル、チャンク、
  revision、鍵世代、暗号スイート、ペイロード長、暗号化層を結合
- サーバーは外側だけ、クライアントは内側だけを復号
- 共有v3は`sntrup761 + FrodoKEM-1344-SHAKE`候補を検証ゲート付きで使用し、単一KEMへの
  自動ダウングレードは行わない

#### v3のデータ欠損防止

v3は途中まで書き込まれたチャンクを公開しません。アップロードごとに
`{FileId}/v3/{GUID}`の新しい不変オブジェクトへ書き込み、再読込してSHA-256を検証します。
検証成功後にだけファイルマニフェストを原子的に置き換えます。アップロードまたはマニフェスト
更新に失敗した場合、直前のマニフェストとチャンクが現行データとして残り、未コミットのオブジェクトは
ファイル経由で読み出せません。欠損・途中切断・ハッシュ不一致はゼロ埋めや部分平文として返さず、
fail-closedでエラーにします。

これは途中書き込みやメタデータとデータの順序不整合を防ぐ仕組みです。ディスク故障、ストレージ
事業者全体の障害、誤削除などの物理的消失には、別途ストレージ冗長化、スナップショット、バックアップ、
復元テストが必要です。

### CistaNAS v4（暗号形式 v4）

CistaNAS v4 は非推奨で、既存ボリューム向けに `/api/v1/v4` で提供する独立した暗号形式です。
v3 の保存領域・プロトコルとは分離し、サーバー側の外側AEADに Camellia-256-CCM を使用します。
v4のスイート識別子とチャンクマジックを使用するため、v3のエンベロープをv4として
受け付けません。形式と運用上限は
[`docs/CistaNAS-v4-crypto-implementation.md`](docs/CistaNAS-v4-crypto-implementation.md)
を参照してください。

### CistaNAS v5（グループ通信）

グループ E2EE ボリューム（`group__{groupName}`）の読み書きには `/api/v5` を使います。ファイルの暗号化と復号はクライアントが行います。サーバーはグループへの所属を確認し、転送するチャンクを Camellia-256-CCM で保護します。

```mermaid
sequenceDiagram
    participant C as クライアント
    participant S as v5 サーバー
    participant B as S3 / チャンクストア
    C->>S: 書き込み（E2EE チャンクを通信鍵で暗号化）
    S->>S: 鍵の世代と認証タグを検証して通信層を復号
    S->>B: E2EE チャンクをそのまま保存
    C->>S: 読み取り要求
    S->>B: チャンク取得
    B-->>S: 保存済みの E2EE チャンク
    S-->>C: 現在の通信鍵で暗号化して返送
    C->>C: 通信層を検証し、E2EE を復号
```

メンバーの追加・削除時にグループ通信鍵とその世代を更新します。旧世代で暗号化した送信チャンクは拒否されます。通信鍵の更新だけで S3 のデータを書き換えたり、配布済みの E2EE 鍵や取得済みのファイルを失効させたりすることはありません。

**更新時の注意**　サーバーと全クライアントを一緒に更新してください。旧ヘッダーのグループボリュームにも v5/v6 の制限が適用されます。通常の v1 ボリュームは引き続き利用でき、v3・v4 は互換性維持のためだけに利用できます（非推奨）。

新規保存ではクライアントが復号した名前を照合し、サーバーが確定時にカタログの版を確認します。競合（HTTP 409）が発生したら一覧を更新して保存先を確認してください。既存の重複項目はマウント時に `conflict-…` または `conflict-dir-…` の別名で表示します。

#### v5 の保護範囲

TLS はログイン情報と鍵配布を含む接続全体を保護します。通信暗号は HKDF で送受信と世代を分け、鍵を持たない中継者によるチャンクの改変や転用を検出します。グループ通信鍵は共有され、個人の署名にはなりません。漏洩するとその世代の通信層を復号・偽造できます。サーバー侵害時も独立した E2EE 鍵は保護の前提です。サーバーによる削除、巻き戻し、配布するブラウザコードの改変は防げません。

v5 の確定・移動・削除などには `expectedRevision` が必須です。未指定は HTTP 400、競合は HTTP 409 です。通信鍵の更新は配布済みの E2EE 鍵に影響しません。

クライアントは操作対象を確認した時点の版を送ります。HTTP 409 の `v5_transport_epoch_changed` を受けた場合だけ、所属を再確認して鍵を取得し直し、1 回まで再試行します。送信時はリースを使い、保存済みチャンクの版とハッシュも照合します。

復元前に全ノードを停止し、バックアップの外で新しい GUID を発行して各ノードの `CistaNas__V5__RestoreId` に設定します。復元後に `dotnet CistaNAS.Web.dll --v5-restore-keys=true` を 1 台で実行します。成功を確認してから、同じ ID を設定したままサービスを再開してください。

[グループ通信鍵と保存処理の詳細](docs/CistaNAS-v5-group-transport.md)。v6のハイブリッドKEMと読み取り整合性は
[`docs/CistaNAS-v6-hybrid-kem.md`](docs/CistaNAS-v6-hybrid-kem.md)を参照してください。

## メディアストリーミング

ブラウザでの動画・音声・画像のプレビューに対応。

### 通常ボリューム

1. 認証後に短命ストリーミングトークン（60秒有効）を発行
2. トークン付き URL を `video`/`audio`/`img` の `src` に設定
3. HTTP Range 要求でシーク対応のネイティブストリーミング

### E2EE ボリューム

1. チャンクを順次ダウンロード・復号
2. Blob URL を生成して `video`/`audio`/`img` の `src` に設定

対応形式: jpg, png, gif, webp, bmp, svg, avif, tiff, mp4, webm, mkv, mov, mp3, wav, ogg, aac, flac, opus 等

## API エンドポイント

```
# 認証
POST   /api/v1/auth/setup             初期管理者作成
POST   /api/v1/auth/login             ログイン
POST   /api/v1/auth/change-password   パスワード変更

# ボリューム
POST   /api/v1/volumes/               ボリューム作成
GET    /api/v1/volumes/               ボリューム一覧
POST   /api/v1/volumes/{name}/mount   マウント
POST   /api/v1/volumes/{name}/lock    ロック
POST   /api/v1/volumes/{name}/grant   アクセス権付与
POST   /api/v1/volumes/{name}/revoke  アクセス権剥奪

# ファイル
GET    /api/v1/files/{volume}/                         ファイル一覧
GET    /api/v1/files/{volume}/integrity                チャンク整合性監査（所有者）
POST   /api/v1/files/{volume}/repair/{*path}            要修復ファイルの再検証・復旧（所有者）
POST   /api/v1/files/{volume}/gc?dryRun=true            孤児チャンクGC（既定は確認のみ、所有者）
POST   /api/v1/files/{volume}/{*path}                  アップロード
GET    /api/v1/files/{volume}/{*path}                  ダウンロード
DELETE /api/v1/files/{volume}/{*path}                  削除

# メディアストリーミング
POST   /api/v1/stream/token                          トークン発行
GET    /api/v1/stream/{volume}/{*path}?token=xxx      ストリーミング

# E2EE
POST   /api/v1/e2ee/create-volume                     E2EE ボリューム作成
POST   /api/v1/e2ee/{volume}/mount                    マウント
POST   /api/v1/e2ee/{volume}/create-file              ファイルエントリ作成
POST   /api/v1/e2ee/{volume}/upload-chunk/{fileId}/{index}   チャンクアップロード
GET    /api/v1/e2ee/{volume}/download-chunk/{fileId}/{index}  チャンクダウンロード
PATCH  /api/v1/e2ee/{volume}/finalize-file/{fileId}           アップロード確定
DELETE /api/v1/e2ee/{volume}/files/{fileId}                   ファイル削除
GET    /api/v1/e2ee/{volume}/files                           ファイル一覧
GET    /api/v1/e2ee/{volume}/integrity                         暗号文整合性監査（所有者）
POST   /api/v1/e2ee/{volume}/repair/{fileId}                  要修復ファイルの再検証・復旧（所有者）
POST   /api/v1/e2ee/{volume}/gc?dryRun=true                   孤児チャンクGC（既定は確認のみ、所有者）
POST   /api/v1/e2ee/{volume}/add-wrapped-key                 共有鍵追加

# 管理者
GET    /api/v1/admin/storage/sqlite-sync                    クラウドSQLite同期状態

# グループ
GET    /api/v1/groups/                                グループ一覧
POST   /api/v1/groups/                                グループ作成
DELETE /api/v1/groups/{name}                          グループ削除
POST   /api/v1/groups/{name}/members                  メンバー追加
DELETE /api/v1/groups/{name}/members/{username}       メンバー削除
```

## WebDAV アクセス

WebDAV クライアントから `https://<host>/dav/<volume-name>/` にアクセスする。

Basic 認証と JWT の両方に対応。

E2EE ボリュームはサーバーがファイル名・内容を復号できないため、WebDAV には対応していません。
Web UI、ブラウザクライアント、またはネイティブクライアントを使用してください。外部暗号化ツール
（rclone crypt 等）は通常のサーバー側暗号化ボリュームと併用できます。

### v3 API（非推奨・新形式専用）

v3エンドポイントは`/api/v1/v3`配下にあり、v3機能ゲートが必要です。パスワード由来のログイン、
暗号初期化・パスワード変更、ボリューム解錠・ロック、ファイル作成、チャンクのアップロード・
ダウンロード、Identity Key登録、共有メンバー変更、鍵ローテーションを提供します。
v3データを旧`/api/v1/e2ee`へ送信してはならず、旧データをv3で開いてはなりません。

### v4 API（非推奨・新形式専用）

v4エンドポイントは`/api/v1/v4`配下にあり、v4機能ゲートが必要です。v3 APIと同じ
パスワード導出・解錠・ファイル・チャンク・Identity Key・共有・鍵ローテーションを、
Camellia-256-CCMの外側層で提供します。v4データをv3または旧E2EE APIへ送信してはなりません。

### v5 API（グループ通信専用）

グループボリュームの一覧は `GET /api/v5/group-volumes` で取得します。以下は `/api/v5/groups/{groupName}` 配下の主な操作です。

| メソッド | パス | 操作 |
|---|---|---|
| POST | `volume` | ボリュームを作成 |
| GET | `transport-key` | 現在の通信鍵と世代を取得 |
| GET | `entries` | ファイル・フォルダとカタログの版を取得 |
| PUT / GET | `files/{fileId}/chunks/{chunkIndex}` | チャンクを書き込み・読み取り |
| PATCH | `files/{fileId}/finalize` | 書き込みを確定 |

メンバー管理には引き続き `/api/v1/groups` を使います。グループボリュームへの旧 E2EE・ファイル API、旧ボリューム管理、通常マウント、旧ストリーミング経路からのアクセスは拒否されます。旧グループボリューム作成 API は `410 Gone` を返します。

#### v5の読み取り整合性と平文メモリ

v5の各ファイルは、チャンクごとのrevisionやカタログ全体の版とは別に`contentGeneration`を持ちます。
Windows/Dokanのハンドル、WASMのダウンロード、Android/iOSのプレビュー・ストリームは、読み取り開始時の
世代を各チャンク要求へ引き継ぎます。ファイルの置換・削除・縮小・拡張、または確定済みチャンクの変更を
検出すると、サーバーはHTTP 409（`v5_read_content_generation_changed`）を返します。クライアントは旧世代と
新世代を混在させず、検証が完了する前に結果を公開しません。無関係なファイルの変更や通信鍵のローテーション
だけでは対象ファイルの読み取りを中断しませんが、各要求のメンバー認可は継続します。

平文はチャンク単位でRAM上だけに展開します。CistaNASは復号済み一時ファイル、平文の永続キャッシュ、
メモリ不足時の平文ディスク退避を作成しません。不要になった機密バッファは消去し、v5転送枠は件数だけでなく
容量で制御します。利用者が明示的に指定したダウンロード先への保存はこの保証の対象外です。

OSのスワップ・休止状態ファイル・クラッシュダンプや、外部アプリが管理するキャッシュは完全には制御できません。
必要に応じて暗号化または無効化してください。運用上は`3 × 同時転送数 × 最大チャンクサイズ`にOS・アプリ・
HTTP・ストレージの余裕を加え、66 MiBチャンク2並列ではサーバー・デスクトップに1 GiB以上を推奨します。

ベンチマークは変更前後で`4 MiB × 1`、`16 MiB × 2`、`66 MiB × 2`、`66 MiB × 2 × 5`、
`66 MiB × 2 × 100`およびメモリ制限下の連続転送を同一条件で測定します。割り当て量、常駐メモリ、GC、
CPU、スループット、レイテンシ、転送後のメモリ使用量はPR本文と`V5TransferBenchmark`のログに記載します。
実施していないWindows/Dokan実機、RustFS/S3、WASM/Playwright、Android/iOS、メモリ制限サーバーは未検証と明記します。
今回の同一マシンでの暗号処理測定では、累積割り当て量は5条件でそれぞれ56.0、448.1、1848.0、9240.1、
184802.0 MiBとなり、50%削減目標は未達でした。BouncyCastleのpacket型Camellia-CCM内部領域が制約であり、
本PRでは容量ベースの転送予算とバッファ消去までを実施します。CCMのプール対応やライブラリ変更は、暗号形式を
変えない別PRで検討します。ネットワークレイテンシ・グループロック待機時間はこの暗号ベンチマークでは未測定です。

## セキュリティ対策

- **認証タイミング攻撃対策** — ユーザー存在の有無に関わらず応答時間を均一化（ダミー Argon2id 計算）
- **パスサニタイザ** — ディレクトリトラバーサル防止（API・WebDAV 両対応）
- **レート制限** — 認証エンドポイント 10 req/min/IP、API 全体 100 req/min/IP
- **認証ロックアウト** — 5 回失敗で 15 分間ロック（1 試行ごとに Argon2id ハッシュ 64 MiB / 4 パスのコスト）
- **セキュリティヘッダ** — CSP, HSTS, X-Content-Type-Options, X-Frame-Options 等
- **JWT 署名鍵** — 本番環境で 32 バイト以上必須（開発環境ではランダム生成）
- **ストリーミングトークン** — 60 秒有効・短命・URL ベースアクセス用・最大 10,000 個
- **HTTPS/TLS終端は設定可能** — 既定は本番HTTPをHTTPSへリダイレクトし、ストリーミング応答とトークン発行はキャッシュ禁止
- **保存データの完全性** — 新規サーバー暗号化は認証付き `chacha20` チャンク方式。旧AES-XTSボリュームはマウントせず、バックアップ後に再作成
- **エラーメッセージ** — 資格情報の情報漏洩なし（セキュリティログのみ詳細を記録）
- **Kestrel** — リクエストボディ上限 10 GiB、ヘッダタイムアウト 30 秒
- **鍵消去** — メモリ内の鍵（マスターキー・KEK）を `CryptographicOperations.ZeroMemory` で消去
- **v3のfail-closed保存コミット** — 不変チャンク、原子的マニフェスト、保存後SHA-256検証、欠損時のゼロ埋め禁止
- **v3機能ゲート** — 非推奨のv3、Camellia-CCM、複合KEMは既存ボリューム互換のためデフォルト有効。必要な環境では明示的に無効化でき、自動フォールバックは行わない
- **v4のfail-closed保存コミット** — 独立した`v4/`メタデータ、不変チャンク、原子的マニフェスト、保存後SHA-256検証、欠損時のゼロ埋め禁止
- **v4機能ゲート** — 非推奨のv4、Camellia-256-CCM、複合KEMを独立して制御し、v3やGCMへの自動フォールバックは行わない

## Docker

```bash
# イメージビルド
docker build -t cistanas .

# ローカルモードで起動
docker compose up

# S3 (RustFS) モードで起動
docker compose --profile s3 -f docker-compose.yml -f docker-compose.s3.yml up
```

Compose の HTTP ポートは `127.0.0.1` にのみバインドされます。外部公開する場合は、
証明書を管理する nginx / Caddy 等を前段に置き、`X-Forwarded-Proto` を正しく設定してください。
Cloudflareからoriginへ接続する場合は `CISTANAS_BIND_ADDRESS=0.0.0.0 CISTANAS_SCHEME_MODE=proxy`
などを設定し、origin側のファイアウォールはCloudflareの送信元IPだけに制限してください。
Kubernetes の各 Ingress も HTTPS listener・証明書・HTTP→HTTPS リダイレクトを構成してから公開し、
アプリの `CistaNas:TrustedProxies` には実際のプロキシIP/CIDRだけを登録してください（Cloudflareの公開IP範囲を
登録する場合も、公式の最新範囲だけに限定してください）。

HTTP/TLS の動作は `CistaNas:Network:SchemeMode` で切り替えます。既定値は `https-redirect`（本番の
HTTPをHTTPSへリダイレクト）、CloudflareなどがTLS終端してoriginへHTTPで接続する場合は `proxy`、
閉域のHTTP運用だけを許可する場合は `http` を指定します。`proxy` の場合はCloudflare/Ingress側で
外部HTTP→HTTPSリダイレクトを有効にし、originを直接インターネットへ公開しないでください。

### DebianへのSSHデプロイ

#### 短いコマンドで構築

この変更を含むRelease公開後、Debian 12/13上で次を実行すると、ドメイン、証明書用メール、SSH接続元IPを対話形式で確認します。
このコマンドはインターネットから取得したスクリプトをroot権限で実行するため、内容を確認する場合は先にダウンロードしてください。

```bash
curl -fsSL https://github.com/actbit/CistaNAS/releases/latest/download/install.sh | sudo bash
```

既定はSQLite・ローカルストレージで、初期管理者パスワードは自動生成されます。SSH鍵は事前に設定してください。
初回起動スクリプトなど、端末から入力できない環境では、引数を指定できます（rootで実行する場合は `sudo` 不要）。

```bash
curl -fsSL https://github.com/actbit/CistaNAS/releases/latest/download/install.sh | sudo bash -s -- \
  --domain nas.example.com --email admin@example.com --ssh-allow 203.0.113.10/32 --user deploy
```

DBとS3を指定する例です。示したファイルはあらかじめ安全な方法でサーバーへ配置し、rootのみ読み取り可能にしてください。
コマンド中のファイルパスはrootから見たパスです。

```bash
curl -fsSL https://github.com/actbit/CistaNAS/releases/latest/download/install.sh | sudo bash -s -- \
  --domain nas.example.com --email admin@example.com --ssh-allow 203.0.113.10/32 --user deploy \
  --db-provider postgresql --db-connection-file /root/cistanas-db-connection \
  --storage s3 --s3-bucket example-bucket --s3-region us-east-1 \
  --s3-endpoint https://s3.example.com --s3-prefix cistanas/ --chunk-storage auto \
  --s3-access-key-file /root/cistanas-s3-access --s3-secret-key-file /root/cistanas-s3-secret \
  --s3-put-if-none-match true --s3-put-if-match true --s3-delete-if-match false \
  --admin-password-file /root/cistanas-admin-password
```

`--db-provider` は `sqlite`、`postgresql`、`s3` を選べます。`s3` のDBを使う場合は `--storage s3` も必要です。
各条件付きリクエストは省略時 `true` です。`false` はS3互換サービス側の対応を確認して選択してください。
無効化するとロックや並行操作の安全性に影響します。初回構築には空のDB・専用バケットを使用してください。
各機密値は直接引数でも指定できますが、シェル履歴やプロセス一覧に残るため `-file` を推奨します。
VPSのユーザーデータに直接記載すると事業者やOS側に残る可能性があるため、秘密情報は別途安全に配置してください。
省略したS3認証情報はAWS SDKの既定の認証方法を使用します。全オプションは `install.sh --help` で確認できます。

#### VPSの初回起動時に自動構築

次回以降のReleaseに含まれる `user-data.sh.example` を、VPSの初回起動スクリプトとして使えます。
先頭のドメイン、メールアドレス、SSH接続元IP、既存SSHユーザー名を編集してください。
cloud-initのユーザーデータでシェルスクリプトを受け取れる環境でも使えます。netcupの入力方法は
契約とOSイメージにより異なるため、利用する画面の対応形式を確認してください。

事前にSSH公開鍵の登録と、CloudflareでのDNS設定が必要です。サーバーのIPが確定してDNSへ設定されるまで
証明書発行は成功しません。Cloudflare側でHTTPの認証パスを通し、初回発行時にはoriginにHTTPで接続できるようにします。
既存のサーバー設定を変更するため、専用の新規Debian 12/13サーバーで使用してください。

初回起動時に署名鍵とランダムな初期管理者パスワードをサーバー上で生成します。アプリへの外部アクセスは
管理者作成が成功するまでnginxで503を返します。初期パスワードはSSHまたはサーバーコンソールから
`sudo cat /root/cistanas-initial-admin.json` で確認し、ログイン後に変更してファイルを削除してください。
初期化処理のエラーはcloud-init対応環境では `/var/log/cloud-init-output.log` で確認できます。
失敗時は自動で公開を解除しないため、状態と上記の資格情報ファイルを確認してください。
一度作成されたサーバーでスクリプトを再実行しても、既存データを上書きしないよう停止します。

#### サーバーで手動実行

Debianサーバー上で初回構築できます。今後作成されるGitHub Releaseには構築用ファイル一式も含まれます。
以下は公開リポジトリの場合です。リポジトリを取得済みなら `deploy/debian` を使うこともできます。
`appsettings.json.example` をコピーし、ホスト名と署名キーを設定してから実行します。
手動実行では管理者は自動作成されません。初回セットアップ画面へのアクセスを制限してから管理者を作成してください。
SSH鍵でログインできる既存ユーザーと、SSH接続元IPを指定してください。

```bash
mkdir cistanas-setup && cd cistanas-setup
curl -fL -O https://github.com/actbit/CistaNAS/releases/latest/download/cistanas-debian-setup.tar.gz
curl -fL -O https://github.com/actbit/CistaNAS/releases/latest/download/cistanas-debian-setup.tar.gz.sha256
sha256sum -c cistanas-debian-setup.tar.gz.sha256
tar -xzf cistanas-debian-setup.tar.gz
cp appsettings.json.example /tmp/cistanas-settings.json
chmod 600 /tmp/cistanas-settings.json
# /tmp/cistanas-settings.json の AllowedHosts と署名キーを編集する
sudo bash install.sh deploy /tmp/cistanas-settings.json '管理元のIPアドレス' '' '' actbit/CistaNAS nas.example.com admin@example.com
rm /tmp/cistanas-settings.json
```

最後の2引数は公開するドメインとLet's Encrypt用メールアドレスです。Cloudflareのプロキシを有効にしたDNSを事前に設定し、
HTTPの `/.well-known/acme-challenge/` がCloudflareの認証・WAF・HTTPSへの強制転送に遮られないようにしてください。
初回発行前はCloudflareとorigin間をHTTPで接続できる必要があります。発行後はCloudflareのSSL/TLSモードを
`Full (strict)` に設定してください。Certbotのタイマーが更新し、更新後にnginxを再読み込みします。
`sudo certbot renew --dry-run` で更新の疎通を確認できます。自動更新にはCloudflareを通る80番ポートが必要です。

GitHub Releaseの最新版を取得し、整合性を検証してsystemdサービスとして起動します。
既存のbootstrapと同様、nginxとUFWを設定し、WebアクセスをCloudflareのIPに制限します。
既存のファイアウォールやnginx設定が変更されるため、専用サーバー向けです。Cloudflare Origin証明書を使う場合は、
SSH接続元IPに続けて証明書と秘密鍵のパスを指定します。初回構築後の更新は管理画面から行えます。
Debian 12/13に対応します。既存のUFW許可ルールやクラウド側のファイアウォールも確認してください。
CloudflareのIP範囲は構築時に取得するため、変更時は再デプロイが必要です。証明書未指定時はorigin区間がHTTPになります。

`deploy/debian/Deploy.ps1` は、初回と更新で同じコマンドを使うためのデプロイスクリプトです。
ローカルでDebian向けの自己完結.NET配布物を作成し、SSHでDebianへ転送してsystemdで起動します。
Debian側では初回だけでなく毎回、nginx・UFW・systemdの設定を冪等に確認します。アプリケーション本体のoriginポートは
`127.0.0.1:8080` のみにバインドされ、外部の80/443はCloudflareの公開IP範囲からだけ許可されます。

Debianには、SSH鍵でログインでき、パスワードなしの `sudo` が可能なユーザーを用意してください。
SSH自体はCloudflareを経由しないため、初回はデプロイ元のIP/CIDRを `-SshAllowFrom` で指定するか、
省略して現在のSSH接続元を自動登録します。IPが変わった場合は新しいCIDRを指定して再実行します。

本番の `appsettings.json` は秘密ファイルとしてリポジトリ外で管理します。
リポジトリ内の `CistaNAS.Web/appsettings.json` は共通の既定値として残し、秘密値はそこへ書き込まず、
デプロイ用の `deploy/debian/appsettings.json` にだけ記載してください。

```powershell
Copy-Item deploy/debian/appsettings.json.example deploy/debian/appsettings.json
# deploy/debian/appsettings.json を編集し、次を設定する
#   AllowedHosts
#   CistaNas:Jwt:SigningKey（UTF-8で32バイト以上）
# JWT鍵の生成例: [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(48))

.\deploy\debian\Deploy.ps1 `
  -HostName nas.example.com `
  -UserName deploy `
  -SshKeyPath "$env:USERPROFILE\.ssh\id_ed25519" `
  -SettingsFile .\deploy\debian\appsettings.json `
  -SshAllowFrom "203.0.113.10/32" `
  -OriginCertificateFile .\deploy\debian\cloudflare-origin.crt `
  -OriginKeyFile .\deploy\debian\cloudflare-origin.key
```

SSHユーザー証明書をファイルパスではなく文字列で渡す場合は、`SshPrivateKey` と
`SshCertificate` を使用できます。秘密値をコマンド履歴へ直接書かず、環境変数やシークレットストアから渡してください。

```powershell
$sshPrivateKey = $env:CISTANAS_SSH_PRIVATE_KEY
$sshCertificate = $env:CISTANAS_SSH_CERTIFICATE
.\deploy\debian\Deploy.ps1 `
  -HostName ssh-origin.example.com `
  -UserName debian `
  -SshPrivateKey $sshPrivateKey `
  -SshCertificate $sshCertificate `
  -SettingsFile .\deploy\debian\appsettings.json
```

文字列の秘密鍵・証明書は実行中だけ一時ファイルへ書き込み、SSH転送終了後に削除します。
`SshCertificate` はOpenSSHユーザー証明書（通常は `*-cert.pub` の内容）であり、Cloudflare Origin CA証明書とは別物です。

`deploy/debian/appsettings.json` は `.gitignore` 済みで、配布物には含めません。
デプロイ時にDebianの `/etc/cistanas/appsettings.Production.json` へroot所有・`cistanas` グループ読み取り専用で配置します。
アプリデータは `/var/lib/cistanas/data` に保存されるため、初回も更新も上記の同じコマンドで実行できます。

Cloudflare Origin CA証明書と鍵を指定した場合は、nginxが443でTLSを終端し、CloudflareのSSL/TLSモードは
`Full (strict)` にします。証明書を指定しない場合はHTTP originで起動しますが、本番ではOrigin CA証明書を
設定してから `Full (strict)` に切り替えてください。CloudflareのIP範囲はデプロイ時に公式エンドポイント
から取得するため、リポジトリ内に固定値を持ちません。サーバー側のクラウドファイアウォールやセキュリティ
グループも、80/443はCloudflareのIP範囲のみ、SSHは管理用IPのみになるよう同じ制限を設定してください。

### Releaseからsystemd用配布物への自動公開

`release` ブランチへマージすると、`.github/workflows/release.yml` が自動的に次を実行します。

1. 既存のバージョンタグを確認し、最初は `v0.1.0`、以降はパッチ番号を加算したバージョンを決定
2. `linux-x64` と `linux-arm64` の自己完結.NET配布物をビルド
3. ビルド成功後にバージョンタグを作成
4. tar.gzとSHA-256チェックサムをGitHub Releaseへ添付

同じコミットでワークフローを再実行しても、既存のバージョンタグを再利用します。Debian側の
管理画面の「設定」→「アプリケーション更新」の「更新を確認」ボタンを押したときだけGitHub Releaseを確認します。
管理者が更新ボタンを押したときだけ、
root権限のsystemdサービスが配布物のSHA-256を検証して `/opt/cistanas/releases` を切り替え、systemdを再起動します。
ヘルスチェックに失敗した場合は直前の配布物へ戻します。初回のDebian構築と緊急時の手動デプロイは
従来どおり `Deploy.ps1` のSSHデプロイを使います。

公開リポジトリなら追加設定は不要です。非公開リポジトリの場合は、Debianのroot専用ファイル
`/etc/cistanas/update.env` にGitHubの読み取り専用トークンを設定します。

```bash
sudoedit /etc/cistanas/update.env
# CISTANAS_GITHUB_REPOSITORY=actbit/CistaNAS
# CISTANAS_GITHUB_TOKEN=<GitHubの読み取り専用トークン>
sudo chmod 600 /etc/cistanas/update.env
# 更新確認は管理画面の「更新を確認」ボタンから実行する
```

### 環境変数

| 変数 | 説明 |
|---|---|
| `CistaNas__Database__Provider` | DB プロバイダ（`sqlite` / `postgresql` / `s3` / `azureblob` / `gcs`） |
| `CistaNas__Database__ConnectionString` | PostgreSQL: 接続文字列 |
| `CistaNas__Database__KeepAliveIntervalSeconds` | PostgreSQL 互換DBへのキープアライブ間隔（秒、`0` で無効） |
| `CistaNas__Storage__Provider` | ストレージプロバイダ（`local` / `s3` / `azureblob` / `gcs`） |
| `CistaNas__Storage__BucketOrContainer` | バケット/コンテナ名 |
| `CistaNas__Storage__RegionOrConnectionString` | S3: リージョン、Azure: 接続文字列 |
| `CistaNas__Storage__EndpointOverride` | S3: RustFS 等のエンドポイント URL |
| `CistaNas__Storage__VolumeDataPath` | volume.dat / クラウドSQLiteの永続ローカルパス（クラウドDBでは必須） |
| `CistaNas__Backup__Enabled` | 世代管理付き自動バックアップを有効化 |
| `CistaNas__Backup__DestinationPath` | バックアップ先（相対パスは DataRoot 基準） |
| `CistaNas__Backup__IntervalHours` | 自動バックアップ間隔（時間） |
| `CistaNas__Backup__RetentionCount` | 保持世代数 |
| `CistaNas__Backup__IncludeDatabase` | SQLiteスナップショットを含めるか |
| `CistaNas__Volume__ChunkStorage` | `local` または `auto`（S3 使用時に自動チャンク） |
| `CistaNas__Volume__ServerChunkSize` | サーバー側チャンクサイズ（バイト） |
| `CistaNas__Jwt__SigningKey` | JWT 署名鍵（Base64） |
| `CistaNas__Auth__DefaultAdminPassword` | 互換用設定。初期管理者の作成には使用されません |
| `CistaNas__Network__SchemeMode` | `https-redirect` / `proxy` / `http` |

## Kubernetes

Kustomize overlay で各クラウドにデプロイ可能。

```bash
# AWS EKS
kubectl apply -k deploy/k8s/overlays/aws

# Azure AKS
kubectl apply -k deploy/k8s/overlays/azure

# Google GKE
kubectl apply -k deploy/k8s/overlays/gcp
```

デプロイ前に Secret を設定する。

```bash
kubectl create secret generic cistanas-secrets \
  --from-literal=CistaNas__Jwt__SigningKey=<base64-32-byte-key> \
  --from-literal=CistaNas__Storage__BucketOrContainer=<bucket-name> \
  -n cistanas
```

各 overlay の構成:

| Overlay | PVC ストレージクラス | ストレージプロバイダ | Ingress |
|---|---|---|---|
| `aws` | `gp3` (20Gi) | S3 | ALB |
| `azure` | `managed-premium` (20Gi) | Azure Blob | Application Gateway |
| `gcp` | `pd-ssd` (20Gi) | GCS | GCE (静的 IP) |

Ingressを公開する前にTLS証明書を設定してください。AWSはALB IngressへACM証明書ARNを追加し、
Azureは `cistanas-tls-cert` をApp Gatewayに登録済みの証明書名へ置換、GCPは `cistanas-tls` Secretを
作成（またはManagedCertificateへ置換）します。Cloudflareを前段に置く場合は、Cloudflare側の
HTTPS強制とorigin制限も有効にしてください。

## DB復旧と更新時の容量・I/O

クラウドSQLiteは単一インスタンス専用です。ローカルDBとWALは永続ボリューム上の
`Storage:VolumeDataPath` に保存してください。SQLiteのbackup APIでWALのコミットを含む整合した
スナップショットを作り、`Database:SyncIntervalSeconds`（既定30秒）ごとに同期・失敗時の再試行を行います。
アップロードは直列化し、再起動時に既存ローカルDBを再送します。ダウンロードは原子的に反映し、
終了・キャンセル・Dispose後もローカル復旧元を保持します。

復旧DBは `<VolumeDataPath>/.cistanas-sqlite/<保存先とBlobKeyのSHA-256>/database.sqlite` に保存します。
未設定時も同じ分離方式を一時ディレクトリに適用します。実際のプロバイダ・エンドポイント・バケット／
コンテナ・プレフィックスを区別し、資格情報は識別子に含めません。Azureのキー／SASの更新だけでは復旧先は変わりません。
クラウドのオブジェクト名をローカルのパスとして扱いません。

旧形式の `<VolumeDataPath>/<BlobKey>` または一時ディレクトリ直下にDB・WAL・SHMが残っている場合、
保存先を特定できないため自動では取り込みません。旧BlobKeyが絶対パスや親ディレクトリを指す場合も、
ファイルを変更せず確認します。起動時のエラーに旧パスと新パスを表示し、元ファイルは保持します。
移行前にサーバーを停止してバックアップを取り、そのDBが現在の接続先に属することを確認してください。
DBと存在する `-wal`／`-shm` を、表示された新パスの `database.sqlite`／`database.sqlite-wal`／
`database.sqlite-shm` として移動します。稼働中のDB本体だけをコピーすると未チェックポイントの変更を失います。
移行後に起動して内容・同期を確認してください。接続先やBlobKeyを変える場合も、以前の復旧元は保持して確認してください。

クラウドSQLiteで `Storage:VolumeDataPath` を未設定にすると起動を拒否します。一時ディレクトリへの
フォールバックではコンテナ・ホストの交換に耐えられず、同期成功前にローカルボリュームを失えば最近の
変更が失われるためです。オブジェクトストレージは非同期の複製先です。
重要データには別バックアップを用意し、強い耐久性や複数インスタンスが必要ならPostgreSQLを使用してください。
同じクラウドSQLiteオブジェクトに複数のプロセスから書き込んではいけません。

クラウドSQLiteの最終同期状態は管理者APIで確認できます。`IsStale=true`、`IsDirty=true`、
または `ConsecutiveFailures` が増加している場合は、オブジェクトストレージへの同期が完了していません。
非同期複製のため、最終成功同期以降にローカル永続ボリュームを失うと、その期間のDB更新が失われる可能性があります。
重要なメタデータにはPostgreSQL、またはDBとオブジェクトストレージを同時点で取得するバックアップを使用してください。
`Database:SyncAlertWebhookUrl` を設定すると、連続失敗がしきい値に達した時に `failure`、
失敗後の最初の成功時に `recovered` のJSON通知を送信します。本文はイベント名・時刻・失敗回数・
一般的なエラーだけで、DB内容・パス・資格情報は含みません。Webhookの失敗はログに記録しますが、
SQLite同期の成否は変更しません。

ローカル部分更新は、全体を別領域へ保存してからカタログを切り替えます。空き領域の再利用と、更新・削除後の
不要な末尾の切り詰めにより、同じサイズの繰り返し更新による容量増加を抑えます。更新中は単一ファイルでも
約2倍の容量が必要になり、空き領域の断片化や他ファイルによってはさらに必要です。コピー・旧領域の消去には
ファイル全体に比例するI/Oが残ります。16 MiBファイルの反復更新テストで時間と物理容量を記録します。
汎用的なオンライン圧縮・差分に比例するI/Oへの変更は未実装です。

オブジェクトストレージではE2EEの未確定チャンクを再更新した際、新しいカタログの保存後に
古い未確定世代を削除します。公開済み更新の旧世代削除は、リクエストのキャンセルに依存せず再試行します。
削除失敗が続く場合やプロセスが停止した場合は孤児オブジェクトが残る可能性があります。所有者は
`gc?dryRun=true` で削除候補を確認し、問題がなければ `dryRun=false` で回収できます。
候補は `Volume:ChunkGcHoldHours`（既定24時間）保留され、全カタログの可視チャンク、E2EEの
`PendingChunks`、未完了ジャーナルを確認できない場合は削除しません。
加えて、`Volume:ChunkGcEnabled=true`（既定）では保存済みの全チャンクボリューム（ロック中・
未マウントを含む）を `Volume:ChunkGcIntervalMinutes`（既定60分）ごとにバックグラウンドGCします。ストレージ障害や
参照確認の失敗は削除せず、次周期に再試行します。自動削除を停止する場合は設定をfalseにし、
所有者APIのdry-run確認後に手動実行してください。

チャンク整合性監査は、マウント時にはジャーナルとカタログの存在・形式だけを確認します。
E2EEチャンクボリュームは暗号文の長さとSHA-256だけで検査できるため、ロック中・未マウントでも
バックグラウンド監査の対象になります。サーバー暗号化ボリュームは認証付き復号にボリューム鍵が
必要なため、マウント済みの場合に監査します。
全チャンクの読み取り検査は起動後のバックグラウンド処理へ分離し、1周期あたり
`Volume:IntegrityAuditBatchSize`（既定32）ファイルずつ進めます。監査で異常を検出したファイルは
`NeedsRepair=true` のまま保持し、ダウンロード・更新を拒否します。所有者の整合性APIを呼ぶと、
対象ボリュームを明示的に全量監査できます。監査カーソルはローカルデータ領域へ原子的に保存され、
再起動後も途中位置から再開します。

ファイル削除は、ジャーナルに削除予定を記録した後にカタログから参照を外し、物理チャンクの削除と
ジャーナルのコミットを行います。プロセス停止後に未コミットの削除ジャーナルが残っている場合は、
次回マウント時に削除を完遂する仕様です。削除APIが応答を返す前に停止した場合でも、この確定順序により
再起動後に削除が確定する可能性があります。同じ削除要求の再実行は、対象が無いことを返す冪等な失敗になります。

## テスト

GitHub ActionsでPR・master・releaseへのpush時に、Windowsのサーバー／クライアントテスト、Chromiumのブラウザー
テスト、LinuxのS3／PostgreSQL統合テスト、Android Debug x64／Release arm64ビルドを実行します。
TRX結果を成果物として保存します。実DokanドライバテストはドライバのあるWindows環境で実行するため、
ホスト型CIから除外します。AndroidのネイティブViewerには端末・エミュレーターが必要です
（`CistaNAS.Mobile/Testing/README.md` を参照）。同一checkoutではWebビルドがWASM出力を共有するため、
テストプロジェクトのビルドを順番に行います。

耐久性回帰テストでは、サービスインスタンスを破棄して再生成した後のチャンクデータ復旧、
起動後の段階的整合性監査、保留期間を経過した孤児チャンクの自動GCを検証します。実ストレージの
S3／PostgreSQL統合テストは `CistaNAS.StorageTests` で別途実行します。

```bash
dotnet test
```

暗号化ラウンドトリップ、E2EEチャンク暗号/復号、v3鍵導出・鍵分離、v3二重暗号化、
nonce・タグ・AAD改ざん、欠損・途中切断チャンクの拒否、原子チャンク書き込み時の旧データ保持、
ファイル操作、認証、WebDAV、ボリュームライフサイクル、パスサニタイズ、ストリーミングトークン等を検証します。

## ライセンス

MIT
