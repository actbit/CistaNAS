# V7/V8 同一サーバー共存：停止時の三面資格確認

V8 を新規作成の既定とし、既存 V7 ボリュームを同じサーバーで継続利用するための準備である。通常 Program で明示的な混在稼働プロファイルを追加する。設定なしの書き込み有効化は行わない（クライアントの新規作成の既定選択とは別）。旧データの自動変換も行わない。

- 共通の PostgreSQL と、同じ明示的 S3 接続先の **異なる V7 / V8 バケット** を使用する。単一バケット内の兄弟 prefix は旧方式の広い列挙・削除範囲を十分に分離できないため、初期資格確認では拒否する。
- 独立した停止時の PostgreSQL dump/restore と、双方の独立したローカル暗号文・オブジェクトコピーを比較する。既存の署名付き V8 検証に加え、V8 以外の共有アカウント・グループ・従来カタログ等の全マップ済み行と所有 sequence の状態、旧ストアの正確なキー集合・長さ・全内容 SHA を確認する。旧ストアの検証は V8 容量とは別の明示的上限で、内容を一括で RAM に保持しない。資格確認用 marker と、形式を厳密に検証した固定キーの S3 資格確認 probe だけを別扱いとする（任意の legacy データは除外しない）。
- DB の claim および両バケットの marker を同じ状態に束ねる。旧方式単独・V8 専用の資格、新旧バケットを入れ替えた設定、片方の marker 不整合、active での再開始は拒否する。曖昧な書き込みを補償で消去しない。新たな独立バックアップなしの閉鎖を行わない。
- 既存の canonical writer claim がある場合は無言で従来方式に格下げせず拒否する。旧 V7 暗号文の削除や GC の権限を与えるものではない。

## 明示的な混在稼働（資格確認対象）

- 旧バケットと prefix は従来の `CistaNas:Storage` を維持し、`CistaNas:V8:NormalPostgreSqlWriteServing:MixedLegacy` の `Enabled`、`V8BucketOrContainer`、`V8PathPrefix`、`VerificationMaxBytes`、必要に応じて `VerificationTimeoutSeconds` を指定する。通常の strict signed PostgreSQL writer、HTTPS/host 設定、独立 owner pin と V7 有効化、双方の S3 資格確認は必須。その他のモード・自動バックアップは拒否する。
- 現在は現行 PG スキーマおよび S3 chunk 保管の旧データのみ。従来のローカル volume.dat、SQLite や canonical writer claim は自動移行しない。既存の `cista-settings.json` を使用する場合は独立確認した SHA-256 を `LegacySettingsSha256` に指定する。データ設定や共有 DB を変更する管理操作は停止して実行する。
- 共通の通常ログインと従来の V7 API、明示的に別 provider を受け取る V8 API を同一 HTTPS プロセスに公開する。旧方式の継続操作と新規署名 V8 作成を混在クライアントの既定 UI から利用可能にする。V7 自動変換なし。WebDAV は混在資格確認対象外。
- 停止時は全 HTTP 要求・既存ホストサービス・マウント I/O を停止してから三面 claim を active のまま残す。外部の停止確認、実際の独立 PG dump/restore、V8 と legacy-objects の同一 cut コピー、三面一致でのみ close を許す。復元証拠の新鮮さを自動で仮定しない。
- 資格確認テストでは通常の V7 単独 HTTPS で既存暗号化ファイルを作成した後、同じアカウントで混在 HTTPS を起動し、既存 V7 の読出し・編集と新規 V8 の署名作成・書込、再ログイン、独立した PG と双方のオブジェクトコピーで全バイト復元を検証する。既存の単独 V7/V8 起動条件は緩めない。


### 同一停止 cut の取得コマンド（運用補助）

`--v8-capture-stopped-mixed-postgresql-pair --pg-dump <公式バイナリの絶対パス> --pg-restore <公式バイナリの絶対パス> --output <未作成の絶対パス> --confirm-all-writers-stopped-and-drained --confirm-empty-independent-restore`

通常の明示的な mixed PostgreSQL/S3 構成と独立確認済み pin を環境変数で指定し、別名・別 OID の空 PostgreSQL データベース接続を `CISTANAS_V8_RETAINED_PG_CONNECTION` で指定する。既存 writer と全リクエストを停止し、DB の独立性・空状態を確認する。公式 pg_dump と pg_restore は同一の staged archive を処理し、パスワードをコマンドラインに渡さない。復元先を自動作成・削除・上書きせず、外部で準備する。出力の新規 pair には検証済み dump と V7/V8 の暗号文をまとめる。既存 pair や source claim を変更せず、自動 close や復元稼働はしない。成功時の情報と独立 pin を照合して、既存の明示的 close 操作を行う。

### 初回の独立取得と writer 準備

初回署名 owner volume の作成、全既存 signed volume の独立 pin 確認、全 writer 停止が完了済みであり、DB と V7/V8 双方の保存先に admission claim がない場合に限り、同じ取得コマンドに `--prepare-closed-writer-admission` を明示できる。独立空 DB への復元と双方の暗号文 cut の取得・検証が完了した後、既存の準備処理が再度両 cut、実 S3 条件付き書き込み資格、三面 claim を照合する。初回準備時は全 volume の pin を明示し、署名付き拡張であっても設定外の volume を暗黙に補わない。

成功応答の `initialWriterPrepared: true` は閉じた claim の成立のみを意味する。通常 HTTPS の起動は別途、従来の全起動前提と照合して行う。既存・不確実・部分 claim、旧ペア、復元先の別名でない接続、pin 不足では自動修復せず拒否する。失敗しても完成した独立ペアを保持する。close 用 ID との同時指定は拒否し、フラグなしの取得のみの動作は変更しない。

取得と停止資格の終了を一回にする場合は、事前の inspect で確認した正確な active writer ID と revision を
`--close-expected-writer-id <uuid> --close-expected-revision <uuid>` の両方で明示する。
新規の独立ペアが完成した後に限り、停止時の三面 claim を既存の比較交換で閉じる。
以前の所有者集合は現行の独立検証済み署名付きカットの中から、active claim の既知の digest と完全一致する
唯一の集合を選び、設定済み独立 pin の全てを含むことと、新規署名付き拡張の既存検証を必須にする。
不一致・復元不全・不確実な close の場合は失敗扱いで、保有済みペアを保持する。ID なしは従来どおり取得のみ。

### 上書き前の差分世代の独立保管
停止済み SQLite ペア／混在 PostgreSQL ペアの取得時に `--include-retained-delta-history` を明示すると、現在の署名済みファイルと保持済み G1 を従来の `objects` に保持し、現在の参照から外れた G2 以降の署名・世代付き暗号文を別ディレクトリ `retained-history-objects` に保存する。追加の検証結果は `v8-retained-history.json` に記録される。旧ペアの形式・現在参照集合の指紋は変更しない。新しい取得時は現在ペアと追加履歴の合計が明示した検証予算に収まる必要があり、履歴オブジェクトの不足・改ざんは取得を失敗させる。この二つのディレクトリと同一切断面のDBを一緒に保持し、復元時には独立した所有者ピンで履歴を再構成・検証する。旧ペアの欠けた履歴を復元できるという意味ではなく、削除・容量クレジットも実行しない。

### 別保存先への復元・起動
取得済み dump と両暗号文の復元検証は、それを別 DB・別 S3 に通常稼働させる資格とは異なります。既存 claim は DB OID・保存先に束縛され、現行の初回 prepare で置換できません。別候補への安全な再バインドは未実装です。#515 の実 PG17.12／SeaweedFS4.58 試験では、未準備の通常起動と誤った local 読取専用プロファイルを listener 起動前に拒否し、元／復元先の DB と両保存先、claim と保持 dump が不変であることを確認しました（実試験 1/1、CI 24/24）。#517 の `--v8-verify-detached-postgresql-copy` により、明示した独立復元コピー同士を読取専用で照合できます。正確な閉鎖 Revision、署名済み cut と V7/V8 の全物理オブジェクト集合が必要です。成功は起動資格ではありません。手順は [PG writer オペレーター](v8-postgresql-writer-operator.ja.md) を参照してください。既存 marker や DB claim を削除して復元を進めないでください。[現行状況](v8-current-status.ja.md) を参照。
