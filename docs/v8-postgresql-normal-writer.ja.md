# PostgreSQL/S3の既存V8ボリューム・通常HTTPS書き込み（明示的資格確認）

`NormalPostgreSqlWriteServing.Enabled` は既定false。準備済み二面権限、完全な独立所有者ピン、明示停止確認、TLS証明書・直接unicast IP・ホスト許可リスト、PostgreSQL＋不変S3を要求する。互換S3は同プロファイルの `CompatibleS3OptIn` により個別の条件付き操作検証を実行する。従来のローカル／read-only／private／canonical／legacy／setup／署名・ボリューム作成／共有作成、プロキシを併用しない。通常クライアントの既存署名付きボリュームの読み書き・世代・名前操作を既存のHTTPSハンドラーに接続する。DB自動移行・GC・新規ジョブは行わない。

ホスト停止時、同じwriter drainで完了を待ち、active権限を保持する。新しい独立PGダンプ・復元・暗号文セットが必要なので同プロセスで自動閉鎖せず、明示オフラインcloseを行う。activeの再起動は拒否。実隔離PG/SeaweedFSのstock Programで証明書ピン付きHTTPSログイン・既存ファイル読戻し・2MiB超G1/G2アップロードと全バイト一致・正常停止・active再起動拒否・新規独立復元とfresh closeを検証する。全クライアントの実マウント・動的control plane・実用確認前の既定化は行わない。

## 現行の追加構成

上記は既存ボリューム限定プロファイルの説明です。署名付き動的作成、任意保管庫、V7/V8 同一サーバーは別の明示設定で実装されています。全て従来の独立ピン・停止確認・直接HTTPS・immutable/条件付き S3・閉じた claim が前提です。[混在三面資格](v8-mixed-admission.ja.md)、[現行運用状況](v8-current-status.ja.md) を参照。別保存先への既存 claim の引き継ぎは未実装です。

## 実障害時の確定保全（2027-01-02）

[7系統の実回帰](https://github.com/actbit/CistaNAS/actions/runs/53290816968) の明示準備済み PostgreSQL/SeaweedFS 構成では、tablespace の実 ENOSPC（SQLSTATE 53100、HTTP 500）で旧 G1 と DB/オブジェクト集合を保全し確定 receipt を追加せず、、容量回復後の同じ確定操作は HTTP 200。S3 の条件付き作成衝突は実 412 を返し、旧 G1 を変更せず、正常な保存と独立 G1/G2・現行 G3 の全 SHA を確認した。[DB/S3 障害4系統](https://github.com/actbit/CistaNAS/actions/runs/53288677951) では PG 読取専用・確定後応答喪失・S3 実容量枯渇も確認した。従来の全 writer gate・検証済み停止ペアを維持し、復元先再バインドは別。

## 通常 HTTPS 書込みの追加実証（2027-01-02）

[同時作成](https://github.com/actbit/CistaNAS/actions/runs/53295597043) は同名・別操作 ID の片方のみ確定（敗者409・本文取得/ステージ/admission/receiptなし）、[順序外保存](https://github.com/actbit/CistaNAS/actions/runs/53298511711) は欠落 ordinal の確定を拒否して旧 G1 を維持し同一操作を確定。[#526](https://github.com/actbit/CistaNAS/pull/526) の実 [Linux FUSE](https://github.com/actbit/CistaNAS/actions/runs/53304962930)・[Windows Dokan](https://github.com/actbit/CistaNAS/actions/runs/53304962896) の競合では2ファイルの3世代独立復元 SHA と receipt が一致し敗者の admission はなし。 [4GiB+1 B の実 Linux FUSE](https://github.com/actbit/CistaNAS/actions/runs/53295591263) は明示大容量プロファイルで3世代全 SHA と独立復元を確認した。性能保証、無条件の大容量許可、別物理構成への安全な復旧再稼働は含まない。
