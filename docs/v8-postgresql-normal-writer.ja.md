# PostgreSQL/S3の既存V8ボリューム・通常HTTPS書き込み（明示的資格確認）

`NormalPostgreSqlWriteServing.Enabled` は既定false。準備済み二面権限、完全な独立所有者ピン、明示停止確認、TLS証明書・直接unicast IP・ホスト許可リスト、PostgreSQL＋不変S3を要求する。互換S3は同プロファイルの `CompatibleS3OptIn` により個別の条件付き操作検証を実行する。従来のローカル／read-only／private／canonical／legacy／setup／署名・ボリューム作成／共有作成、プロキシを併用しない。通常クライアントの既存署名付きボリュームの読み書き・世代・名前操作を既存のHTTPSハンドラーに接続する。DB自動移行・GC・新規ジョブは行わない。

ホスト停止時、同じwriter drainで完了を待ち、active権限を保持する。新しい独立PGダンプ・復元・暗号文セットが必要なので同プロセスで自動閉鎖せず、明示オフラインcloseを行う。activeの再起動は拒否。実隔離PG/SeaweedFSのstock Programで証明書ピン付きHTTPSログイン・既存ファイル読戻し・2MiB超G1/G2アップロードと全バイト一致・正常停止・active再起動拒否・新規独立復元とfresh closeを検証する。全クライアントの実マウント・動的control plane・実用確認前の既定化は行わない。

## 現行の追加構成

上記は既存ボリューム限定プロファイルの説明です。署名付き動的作成、任意保管庫、V7/V8 同一サーバーは別の明示設定で実装されています。全て従来の独立ピン・停止確認・直接HTTPS・immutable/条件付き S3・閉じた claim が前提です。[混在三面資格](v8-mixed-admission.ja.md)、[現行運用状況](v8-current-status.ja.md) を参照。別保存先への既存 claim の引き継ぎは未実装です。

## 実障害時の確定保全（2027-01-02）

[7系統の実回帰](https://github.com/actbit/CistaNAS/actions/runs/53290816968) の明示準備済み PostgreSQL/SeaweedFS 構成では、tablespace の実 ENOSPC（SQLSTATE 53100、HTTP 500）で旧 G1 と DB/オブジェクト集合を保全し確定 receipt を追加せず、、容量回復後の同じ確定操作は HTTP 200。S3 の条件付き作成衝突は実 412 を返し、旧 G1 を変更せず、正常な保存と独立 G1/G2・現行 G3 の全 SHA を確認した。[DB/S3 障害4系統](https://github.com/actbit/CistaNAS/actions/runs/53288677951) では PG 読取専用・確定後応答喪失・S3 実容量枯渇も確認した。従来の全 writer gate・検証済み停止ペアを維持し、復元先再バインドは別。

## 通常 HTTPS 書込みの追加実証（2027-01-02）

[同時作成](https://github.com/actbit/CistaNAS/actions/runs/53295597043) は同名・別操作 ID の片方のみ確定（敗者409・本文取得/ステージ/admission/receiptなし）、[順序外保存](https://github.com/actbit/CistaNAS/actions/runs/53298511711) は欠落 ordinal の確定を拒否して旧 G1 を維持し同一操作を確定。[#526](https://github.com/actbit/CistaNAS/pull/526) の実 [Linux FUSE](https://github.com/actbit/CistaNAS/actions/runs/53304962930)・[Windows Dokan](https://github.com/actbit/CistaNAS/actions/runs/53304962896) の競合では2ファイルの3世代独立復元 SHA と receipt が一致し敗者の admission はなし。 [4GiB+1 B の実 Linux FUSE](https://github.com/actbit/CistaNAS/actions/runs/53295591263) は明示大容量プロファイルで3世代全 SHA と独立復元を確認した。性能保証、無条件の大容量許可、別物理構成への安全な復旧再稼働は含まない。

追加の [PG/S3 root 上限](https://github.com/actbit/CistaNAS/actions/runs/53308562109) と [SQLite 固定世代・再送](https://github.com/actbit/CistaNAS/actions/runs/53308568732)（`f859aa389`）では、64 root の独立復元と65件目の書込前拒否、旧 G1/G2 固定読取・同一 receipt・独立 SHA を確認。[S3 実容量枯渇](https://github.com/actbit/CistaNAS/actions/runs/53311772158) は初回・更新時とも旧確定状態を保全。初回試験は容量解放直後の G2 再送が HTTP 500 で失敗し、変更なしの再実行で同一暗号文再送と独立 G1/G2・現行 G3 SHA が一致した。容量回復後の即時再開・所要時間は未保証。

[容量再送の診断追加 #529](https://github.com/actbit/CistaNAS/pull/529) は試験コードのみで、従来の即時再送・期待 HTTP 200 を変えない。[初回・更新容量試験](https://github.com/actbit/CistaNAS/actions/runs/53322470137) は3/3、容量解放後の両再送は HTTP 200。さらに [master `2b53b936` の DB/S3 4系統](https://github.com/actbit/CistaNAS/actions/runs/53329474144) は14/14 TRX 成功（SQLite 実切断前後・読取専用・書込ロック・実 ENOSPC、PG 読取専用・確定後応答喪失、S3 実 ENOSPC と実 GUI 試験）。確定前は旧 G1・receipt 未発行、確定済み応答喪失は同一 receipt、同一操作再送と独立復元 SHA 一致。S3 更新の解放直後再送も HTTP 200。ただし非200時の新診断は未実行、過去の再送失敗の原因および回復時間は未確定。writer gate・本番再送・復旧機能に変更なし。

[96MiB の実 FUSE ページ試験](https://github.com/actbit/CistaNAS/actions/runs/53311776312) は100,663,296 B の G1–G3 の独立 SHA が一致し、fsync は13.708/15.130/1.720秒。G2 の1 B変更は95 GET（5.411秒）・96 stage（7.953秒）。4GiB+1 B では4096 GET（316.459秒）・4097 stage（516.210秒）・final（44.427秒）。現行 G1→G2 は署名済前世代の全量を送る scoped sequential bootstrap、差分 capability は G2 以降（target G3）。初回更新の高速化は署名付き系譜、exact receipt、保持された不変オブジェクト、独立復元の整合が必要な未実装課題。性能保証・writer gate 緩和ではない。
