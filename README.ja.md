# CistaNAS

> 🌐 [English](./README.md) | 日本語

> **E2EEの必須要件：ファイルを開くだけで、端末のディスクに平文を残さない。** デスクトップ・Androidの内蔵ビューアは、通常の閲覧で暗号文のファイル本体もディスクにキャッシュしません。

暗号化 NAS アプリケーション。.NET 10 + ASP.NET Core + Blazor Interactive Server rendering で構築。

ボリューム単位の暗号化（サーバー暗号化は AES-XTS、個人 E2EE は AES-256-GCM、新規 V7 グループの E2EE は ChaCha20-Poly1305）、マルチユーザー鍵管理、ジャーナリング、メディアストリーミング、WebDAV、Dokan.NET クライアント対応。

> **Web版は初期管理者登録・初期設定・ログイン以外では非推奨です。** 既存のWeb機能は引き続き利用できますが、日常のファイル操作・閲覧にはネイティブクライアントを推奨します。本番で機密ファイルを扱う場合は、[デスクトップビューア](docs/desktop-viewer.md)やAndroidアプリを使ってください。

## V8 の現在の対応

新規グループボリュームはデスクトップ・Android・ブラウザで V8 が既定です。未準備サーバーでは V8 の初期設定が必要と表示し、旧方式での新規作成は明示的な別の選択を要します。既存 V7 は同じサーバーでそのまま利用でき、自動移行しません。準備済み mixed writer で V8 の署名付き作成・通常 HTTPS 書き込みを利用できます。SQLite/local 標準構成と PostgreSQL/S3 明示資格構成は異なります。未準備では書き込みを開始しないため、安全な初期設定・独立 pin・停止ペアの確認が必要です。準備済み SQLite/local 標準構成では通常 HTTPS の署名登録・受信スロット作成・署名付き設定変更（対応する使用中スロットを含む）・鍵添付／取消が利用できます（active claim と両保存先 marker を照合）。スロット編集はデスクトップ・Android・ブラウザに実装され、旧 capability で未使用、保持世代対応の追加 capability で使用中の編集を提供します。所有者全員を再照合し、スロットパスワード・KEM 公開鍵は変更しません。実 Windows と Chromium の通常起動・編集・同一 KEM・署名読み戻し・独立復元は #502（CI 24/24）で確認済みです。保持世代対応のサーバー API は、使用中のスロット変更時も既存添付を添付時の署名済み世代に束縛して保持し、旧世代での新規添付や取消済み再送を拒否します。#505 では実 Windows と Chromium の使用中スロット編集・保持署名／鍵・独立復元を確認しました（CI 24/24）。既存添付は暗黙に取り消されず、取消は別操作です。上限は利用中数以上が必要です。#504 で未使用・使用中スロットの Android 分離試験コードを追加し、統合 CI 24/24 と両 APK ビルドは合格しました。[#524](https://github.com/actbit/CistaNAS/pull/524) の隔離ホスト Android 実エミュレーターで未使用・添付済みの両スロット編集、同一 KEM、署名付き読み戻し・ログアウト、通常 HTTPS の V7/V8 3世代独立復元と現在・保持ポリシー署名一致を確認しました（[実試験 1/1](https://github.com/actbit/CistaNAS/actions/runs/53289152103)、[統合 CI 24/24](https://github.com/actbit/CistaNAS/actions/runs/53289192713)）。画面収録は黒画像で外観は未確認、物理端末および PG/S3 の同等編集は別途です。標準の任意保管庫もアカウント単位・既定オフ・手動解除で利用できます。実端末の保管庫操作経路、PG/S3 の復元先再稼働などは残る課題です。

#509 で .NET 10 Minimal API の HTTP リクエスト DTO 検証を有効化しました。宣言された必須項目・文字数・数値範囲等の違反は処理前に HTTP 400 を返します。新規資格情報・新パスワードは長さ制限を適用し、旧資格情報は従来の認証・認可・鍵復号経路で照合して既存データへのアクセスを維持します。V8 writer の許可・独立復元条件は変更していません。

#520 は失敗カウンターのリセット永続化を認証確定の条件とし、#521 は実 PG/S3 Chromium の受領写真50回・テキスト100回、#522 は実 Linux FUSE の未確定ハンドル強制終了と独立復元を確認しました。

追加の [容量・DB・受領者7系統](https://github.com/actbit/CistaNAS/actions/runs/53290816968) と [DB/S3 障害4系統](https://github.com/actbit/CistaNAS/actions/runs/53288677951) は全成功。実 DB 枯渇、条件付き S3 衝突、容量境界、独立セッション、旧世代保全と独立復元を確認しました。全リスク回帰・復旧機能の完成を意味しません。

追加の [PG/S3 同時作成](https://github.com/actbit/CistaNAS/actions/runs/53295597043)、[SQLite](https://github.com/actbit/CistaNAS/actions/runs/53298516855)・[PG/S3](https://github.com/actbit/CistaNAS/actions/runs/53298511711) の順序外書込み、[#526](https://github.com/actbit/CistaNAS/pull/526) の実 [Linux FUSE](https://github.com/actbit/CistaNAS/actions/runs/53304962930)・[Windows Dokan](https://github.com/actbit/CistaNAS/actions/runs/53304962896) 競合書込みが合格。明示した大容量プロファイルでは [4GiB+1 B](https://github.com/actbit/CistaNAS/actions/runs/53295591263) の実 Linux FUSE 3世代書込・全 SHA・独立復元を確認しました。大容量時の確定・全量読取の時間は長く、性能の合格・既定上限の変更を意味しません。

追加の [PG/S3 root 上限](https://github.com/actbit/CistaNAS/actions/runs/53308562109) と [SQLite 固定世代・再送](https://github.com/actbit/CistaNAS/actions/runs/53308568732)（`f859aa389`）では、64 root の独立復元と65件目の書込前拒否、旧 G1/G2 固定読取・同一 receipt・独立 SHA を確認。[S3 実容量枯渇](https://github.com/actbit/CistaNAS/actions/runs/53311772158) は初回・更新時とも旧確定状態を保全。初回試験は容量解放直後の G2 再送が HTTP 500 で失敗し、変更なしの再実行で同一暗号文再送と独立 G1/G2・現行 G3 SHA が一致した。容量回復後の即時再開・所要時間は未保証。 [96MiB 試験](https://github.com/actbit/CistaNAS/actions/runs/53311776312) も3世代の独立 SHA 一致。初回更新は差分ではなく全量 bootstrap。

[容量再送の診断追加 #529](https://github.com/actbit/CistaNAS/pull/529) は試験コードのみで、従来の即時再送・期待 HTTP 200 を変えない。[初回・更新容量試験](https://github.com/actbit/CistaNAS/actions/runs/53322470137) は3/3、容量解放後の両再送は HTTP 200。さらに [master `2b53b936` の DB/S3 4系統](https://github.com/actbit/CistaNAS/actions/runs/53329474144) は14/14 TRX 成功（SQLite 実切断前後・読取専用・書込ロック・実 ENOSPC、PG 読取専用・確定後応答喪失、S3 実 ENOSPC と実 GUI 試験）。確定前は旧 G1・receipt 未発行、確定済み応答喪失は同一 receipt、同一操作再送と独立復元 SHA 一致。S3 更新の解放直後再送も HTTP 200。ただし非200時の新診断は未実行、過去の再送失敗の原因および回復時間は未確定。writer gate・本番再送・復旧機能に変更なし。

- [V8 設計](docs/CistaNAS-v8-volume-slots-design.md)
- [現行の構成、書き込み資格、復元手順と制約](docs/v8-current-status.ja.md)
- [全ドキュメント索引](docs/README.md)

## E2EE：端末への保存ルール

- **平文を暗黙に保存しない。** CistaNASでE2EEファイルを開いたりプレビューしたりするだけでは、復号済みのファイル本体をローカルファイル・一時ディレクトリ・ディスクキャッシュに書き出しません。性能や互換性を理由にした例外は設けず、平文ファイルが必要な形式はプレビュー非対応とします。
- **ネイティブ版は暗号文もキャッシュしない。** デスクトップ・Androidの内蔵ビューアは通常の閲覧で、ファイル本体を必要に応じて読み込み、メモリ上で処理します。取得した暗号文も復号後の平文も、ビューアはディスクにキャッシュしません。アプリ設定や保護された鍵情報の保存とは別の話です。
- **デスクトップ版プレビューの先読み。** ファイルの種類を問わず、小さな連続読み取りをプレビューごとに最大128 KiBのRAMでまとめます。シーク・終了で破棄し、有効期限は取得時から既定1秒です。環境変数 `CISTANAS_PREVIEW_READ_AHEAD_TTL_MS` で調整できます（0で無効、上限2000ミリ秒）。未設定時は従来の環境変数 `CISTANAS_VIDEO_READ_AHEAD_TTL_MS` が使えます。再取得時は世代とアクセス権を確認します。ファイル本体はディスクに保存しません。
- **明示的な保存とOSの範囲は別。** ユーザーが平文でのダウンロードやエクスポートを選んだ場合は保存します。マウント先を開いた外部アプリのコピーやサムネイル、OSのスワップ・休止状態・クラッシュダンプはCistaNASの管理外です。機密ファイルの閲覧には[マウント不要のデスクトップ内蔵ビューア](docs/desktop-viewer.md)かAndroidアプリを推奨します。

### Androidからのアップロード

個人E2EEまたはV7グループのフォルダで「アップロード」を押し、Androidのファイル選択で1件を選びます。
CistaNASはファイルをストリームで読み、メモリ上でチャンクごとに暗号化します。平文の一時ファイルも
暗号文のディスクキャッシュも作りません。元ファイルとファイル提供元アプリの保存領域はこの対象外です。
サーバーでアップロードが確定した後にのみ一覧を更新します。

同名のファイルやフォルダは上書きしません。ファイル提供元がサイズを報告しない場合や、サーバーが
確定前の非公開アップロードとカタログのリビジョン確認に対応しない場合はアップロードできません。
既存のサーバー暗号化用APIは上書きするため、Androidからのアップロード対象外です。

## 機能

- **ボリューム暗号化** — AES-XTS (IEEE 1619) によるセクタ単位の透過暗号化。暗号化なしのボリュームも作成可能
- **チャンクベースストレージ** — volume.dat を S3/R2 等にチャンク分割保存。VPS のローカルディスクを不要に。サーバー暗号化・E2EE 両対応
- **E2EE（エンドツーエンド暗号化）** — ファイル本体をクライアント側で暗号化（個人 E2EE は AES-256-GCM、新規 V7 グループは ChaCha20-Poly1305）。サーバーに保存するファイル本体は暗号化済み
- **マスターキーはパスワードとは独立した乱数** — 新しい暗号化ボリュームごとに、暗号学的に安全な乱数生成器でマスターキーを新たに生成します。パスワードから導出するのは、マスターキーを保護する別の鍵（KEK）のみです。同じパスワードを使ってもマスターキーは共有されません。サーバー暗号化はサーバーで、個人E2EEとV7のオーナー鍵はクライアントで生成します。[鍵生成の詳細](docs/master-key-generation.md)
- **マルチユーザー鍵管理** — ユーザーごとに独立した Argon2id+PBKDF2 → KEK でマスターキーをラップ。パスワード変更時は対象ユーザーのエントリのみ再ラップ
- **共有ボリューム** — オーナーが他ユーザーにアクセス権を付与・取り消し可能。グループ単位のアクセス制御にも対応
- **メディアストリーミング** — ネイティブクライアント内で再生。通常ボリュームは HTTP Range に対応。ブラウザのE2EEプレビューは MediaSource 対応の動画・音声のみ
- **クライアント対応** — ブラウザ (Blazor + Web Crypto API)、Windows (Dokan.NET 仮想ファイルシステム)、Android、WebDAV (rclone / RCX)
- **組み込みViewer** — Windowsはマウント済みボリュームの画像・テキストをRAMで表示。Androidは画像・テキスト・動画・音声・PDF（PDFはAndroid 8以降）に対応し、暗号化チャンクまたはHTTP Rangeを必要な範囲だけ読み込む。復号ファイルのキャッシュや外部アプリへの共有は行わない
- **ジャーナリング** — 書き込み操作のクラッシュリカバリ
- **CistaNAS v7 グループ通信形式** — Camellia-256-CCMをクライアント–サーバー間のグループ通信ラッパーとして使用し、S3には内側のE2EEチャンクをそのまま保存
- **WebDAV** — 外部クライアントから直接アクセス可能
- **REST API** — `/api/v1` にボリューム・ファイル・認証・E2EE・ストリーミングエンドポイントを提供
- **セットアップウィザード** — 初回起動時に管理者ユーザーを作成
- **クラウド対応** — コンテナ化（Docker）+ クラウドストレージ（S3 / Azure Blob / GCS）+ Kubernetes マニフェスト

Androidでは接続画面に名前付きの接続先を複数保存できます。切り替えるにはボリューム一覧の「ログアウトして接続先を変更」を選びます。保存するのは名前とサーバーのアドレスだけです（HTTPS推奨、URLのパス指定は不可）。接続のたびにログインし直し、切り替え時には端末上のセッション鍵を破棄します。ボリュームの解除にボリューム用またはE2EE鍵用のパスワードが必要な場合は、別途入力してください。 更新時には、以前保存していたアドレスが最初の接続先に引き継がれます。

## ソリューション構成

| プロジェクト | 役割 |
|---|---|
| `CistaNAS.AppHost` | .NET Aspire オーケストレーション |
| `CistaNAS.Web` | Blazor WebUI + REST API + WebDAV（単一プロセス） |
| `CistaNAS.Client` | Dokan.NET Windows 仮想ファイルシステムクライアント |
| `CistaNAS.Mobile.Core` | Androidのロジック・ストリーミング読み取り（UI非依存） |
| `CistaNAS.Mobile` | 内蔵ビューアとE2EEアップロードを備えるAndroidクライアント |
| `CistaNAS.ServiceDefaults` | Aspire 共通設定（テレメトリ・ヘルスチェック） |
| `CistaNAS.Tests` | xUnit テスト (181 tests) |

Linux・macOS: [マウント不要のデスクトップ閲覧](docs/desktop-viewer.md)。Windows のドライブマウントは引き続き Dokan を使います。

E2EEボリュームを他のアプリから開く場合は、[Linuxの読み取り専用FUSEマウント](docs/e2ee-filesystem.md#read-only-linux-command)を使えます。ビューアの利用にマウントは不要です。
通常ボリュームでは、[Linux FUSEによる小容量ファイルの書き込み](docs/e2ee-filesystem.md#ordinary-linux-writes-bounded-profile)を明示的に有効化できます。一時ファイルをリネームして保存するエディタには未対応です。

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
| S3 | `s3` | AWS S3 または S3 互換（新規環境の同梱オプションは SeaweedFS） |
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
      E2eeCrypto             AES-256-GCM / ChaCha20-Poly1305 チャンク暗号化 (Client)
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

### 新規環境で SeaweedFS（S3 互換ストレージ）を使う

既定はローカルストレージのままです。新規の Compose 環境には後述の SeaweedFS の例を使用してください。
Aspire では、専用のランダムな認証情報を `SEAWEEDFS_ACCESS_KEY` と
`SEAWEEDFS_SECRET_KEY` に設定してから起動します。

```bash
ENABLE_SEAWEEDFS=true dotnet run --project CistaNAS.AppHost
```

オブジェクトは `seaweedfs-data` に、アプリの状態は別の `data-seaweedfs` ディレクトリに保存します。
同梱の S3 プロバイダを同時に有効化することはできません。

### 既存の RustFS 環境を維持する（旧構成）

アップデート時は既存の Compose オーバーレイまたは Aspire のフラグをそのまま使用してください。
オブジェクトの自動移行・削除や接続先の自動変更は行いません。既存環境を切り替える場合は、別途移行してデータを検証してください。
外部の S3 互換エンドポイントは引き続き使用できます。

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
    "V7": {
      "Enabled": true,
      "CamelliaCcmValidated": true,
      "SecretProtectorPurpose": "CistaNAS/v7/group-transport-key"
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
| `V7:Enabled` | v7 ハイブリッドKEMグループ通信APIを有効化（デフォルト `true`） |
| `V7:MaxConcurrentTransfers` | サーバープロセスあたりのv7同時チャンク転送数（既定 2） |
| `V7:MaxTransferMemoryMiB` | サーバー側v7転送メモリ予算（MiB、既定 512、最小 256） |
| `V7:TransferWaitSeconds` | v7転送枠の待機上限（既定 5 秒） |
| `V7:TransferTimeoutSeconds` | 本文の読み書きを含むv7転送期限（既定 120 秒） |
| `V7:RestoreId` | v7復元時に全ノードで共有する外部管理のGUID |
| `V7:CamelliaCcmValidated` | v7クライアント–サーバー間 Camellia-256-CCM を有効化（デフォルト `true`） |
| `V7:SecretProtectorPurpose` | v7グループ通信鍵をサーバー側で保護するData Protection purpose |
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
| `Auth:JwtSecurityStampCacheSeconds` | JWTの失効確認は既定値0で毎リクエストDBを照会。正の値は単一プロセスのローカルSQLiteのみ。共有DBでは無視されます。 |
| `Backup:Enabled` | 世代管理付き自動バックアップ（デフォルト無効） |
| `Backup:DestinationPath` | バックアップ先。相対パスは `DataRoot` 基準。別ディスク／別マウントを推奨 |
| `Backup:IntervalHours` | 自動バックアップの間隔（時間、デフォルト24） |
| `Backup:RetentionCount` | 保持する完成済み世代数（デフォルト7） |
| `Backup:IncludeDatabase` | SQLiteの整合スナップショットを含める（デフォルトtrue）。PostgreSQLは別途 `pg_dump` が必要 |
| `Backup:VerifyAfterWrite` | 保存後にSHA-256で読み返し検証する（デフォルトtrue） |
| `Database:SyncFailureAlertThreshold` | クラウドSQLite同期の連続失敗を警告する回数（デフォルト3回） |
| `Database:SyncAlertWebhookUrl` | クラウドSQLiteの失敗・復旧を通知するHTTP(S)エンドポイント（任意） |
| `Database:SyncAlertWebhookTimeoutSeconds` | 通知Webhookのタイムアウト（秒、デフォルト10秒） |

### Data Protection の鍵の永続化

サーバーは ASP.NET Core Data Protection のキーリングを設定済みの DB に保存します。コンテナを作り直す場合も同じ DB を維持してください。新規キーの XML にアプリ独自の暗号化は行わないので、DB・バックアップへのアクセスを制限し、DB またはファイルシステム側で暗号化してください。

更新時に DB の鍵テーブルが空なら、読み取り可能な ASP.NET Core 既定のファイル保存先から鍵を取り込みます。別の場所を使っていた場合は、元の鍵 XML のディレクトリを `CistaNas:Database:LegacyDataProtectionKeysPath` で指定してから起動します（Docker では読み取り専用でマウント）。XML の復号に必要だった証明書や OS の資格情報は引き続き必要です。確認後は取り込み設定を外してください。すでに終了したプロセスのメモリにしかなかった鍵は、暗号化済みレコードからは復元できません。

### 自動バックアップ

`Backup:Enabled=true` と `Backup:DestinationPath` を設定すると、サーバー起動後に
定期的なバックアップを開始します。管理者の設定画面から状態確認と手動実行もできます。
各世代は一時ディレクトリへ作成してから原子的に公開され、保存オブジェクトのSHA-256と
manifestを含みます。SQLiteは実行中にファイルを直接コピーせず、WALを含むSQLite backup API
で整合スナップショットを作成します。

サーバーを強制停止すると、バックアップ先に `.in-progress-*` ディレクトリが残ることがあります。
これは未確定の世代で、バックアップ一覧にも保持世代数にも含まれません。manifest が残っていても
復元元には使わず、バックアップを再実行して新しく公開された世代を検証してください。
不要な領域を解放する場合は、別ホストも含めて、その保存先に書き込むサーバーやジョブが
動いていないことを確認してから、残った一時ディレクトリだけを削除してください。
公開済みの世代は削除しないでください。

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

以下の AES-256-GCM の例は個人 E2EE のものです。新規 V7 グループのファイル本体には ChaCha20-Poly1305 を使います（[V7 グループ共有](#cistanas-v7-グループ共有)）。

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

### CistaNAS V7 グループ共有

新規 V7 グループでは、クライアントがファイル本体を **ChaCha20-Poly1305** で暗号化します。**Camellia-256-CCM** はクライアント・サーバー間の外側の通信層です。サーバーは外側だけを外し、内側の E2EE チャンクをそのまま保存します。既存ボリュームはその場では再暗号化されません。

通信鍵と E2EE GroupKey の共有には sntrup761 と FrodoKEM-1344-SHAKE の両方を使います。
V3・V4 の独立暗号 API と V5・V6 のグループ API は廃止されます。既存ボリュームは自動変換されないため、更新前に
[移行手順](docs/CistaNAS-v7-hybrid-kem.md)を確認してください。

v7 の確定・移動・削除などには `expectedRevision` が必須です。未指定は HTTP 400、競合は HTTP 409 です。通信鍵の更新は配布済みの E2EE 鍵に影響しません。

クライアントは操作対象を確認した時点の版を送ります。HTTP 409 の `v7_transport_epoch_changed` を受けた場合だけ、所属を再確認して鍵を取得し直し、1 回まで再試行します。送信時はリースを使い、保存済みチャンクの版とハッシュも照合します。

通常のコンテナ再作成では、[キーリングを含む同じ DB](#data-protection-の鍵の永続化)を保持します。新しい `RestoreId` は不要です。バックアップからの復元では、保護済みの V7 レコードと同じ時点の、元のキーリングを含む DB を復元します。

復元前に全ノードを停止し、バックアップの外で新しい GUID を発行して各ノードの `CistaNas__V7__RestoreId` に設定します。復元後に `dotnet CistaNAS.Web.dll --v7-restore-keys=true` を 1 台で実行します。成功を確認してから、同じ ID を設定したままサービスを再開してください。

[グループ通信鍵と保存処理の詳細](docs/CistaNAS-v7-hybrid-kem.md)

## メディアストリーミング

通常の閲覧はネイティブクライアントを推奨します。以下は既存のWebプレビューの動作です。

### 通常ボリューム

1. 認証後に短命ストリーミングトークン（60秒有効）を発行
2. トークン付き URL を `video`/`audio`/`img` の `src` に設定
3. HTTP Range 要求でシーク対応のネイティブストリーミング

### E2EE ボリューム

Webでは、ブラウザが MediaSource で再生できる動画・音声のみ、認証済みのチャンクを復号して渡します。画像やブラウザ非対応の形式は、プレビュー用の平文 Blob にフォールバックせず、ネイティブクライアントへ案内します。明示的なダウンロードは引き続き平文ファイルを保存します。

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
E2EEのファイル操作にはネイティブクライアントを推奨します。外部暗号化ツール
（rclone crypt 等）は通常のサーバー側暗号化ボリュームと併用できます。

### v7 API（グループ通信専用）

グループボリュームの一覧は `GET /api/v7/group-volumes` で取得します。以下は `/api/v7/groups/{groupName}` 配下の主な操作です。

| メソッド | パス | 操作 |
|---|---|---|
| POST | `volume` | ボリュームを作成 |
| POST | `transport-key` | ハイブリッド公開鍵で包んだ通信鍵と世代を取得 |
| GET | `entries` | ファイル・フォルダとカタログの版を取得 |
| PUT / GET | `files/{fileId}/chunks/{chunkIndex}` | チャンクを書き込み・読み取り |
| PATCH | `files/{fileId}/finalize` | 書き込みを確定 |

メンバー管理には引き続き `/api/v1/groups` を使います。グループボリュームへの旧 E2EE・ファイル API、旧ボリューム管理、通常マウント、旧ストリーミング経路からのアクセスは拒否されます。旧グループボリューム作成 API は `410 Gone` を返します。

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

## Docker

```bash
# イメージビルド
docker build -t cistanas .

# ローカルモードで起動
docker compose up

# SeaweedFS の新規環境専用。SEAWEEDFS_ACCESS_KEY と SEAWEEDFS_SECRET_KEY を設定してから起動。
docker compose -p cistanas-seaweedfs -f docker-compose.yml -f docker-compose.seaweedfs.yml up -d

# 既存 RustFS 専用。従来と同じプロジェクト名・設定を使用。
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

### E2EE一覧メタデータのキャッシュ

`CistaNas__E2eeCatalogCache__Mode` は `memory`（既定）、`redis`、`none` の排他設定です。Redisには `CistaNas__E2eeCatalogCache__RedisConnectionString` が必要です。専用の非公開Redisと名前空間を使用してください。`CistaNas__E2eeCatalogCache__TtlMilliseconds` は一覧キャッシュの絶対有効期間（既定1000、上限5000）です。RAMの既定上限は1000件・32 MiB、Redisは1件1 MiBとTTLが既定です。Redis全体のメモリ上限はRedis側で設定してください。

対象は個人E2EEのファイル・フォルダ一覧だけです。共有ストレージ上の台帳が正本で、書き込み・認可・世代付きチャンク読み出しにキャッシュを使いません。保存確定後に世代とハッシュを通知します。Redis障害時はRAMに切り替えず正本を読みます。SHA-256はキャッシュ内容の破損検知用で、最新性や認可を保証しません。ファイル本体や復号鍵はキャッシュしません。
