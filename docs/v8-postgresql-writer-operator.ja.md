# PostgreSQL＋S3/SeaweedFS V8停止書き込み権オペレーター

`--v8-prepare-stopped-postgresql-writer` / `--v8-inspect-stopped-postgresql-writer` / `--v8-close-stopped-postgresql-writer`。通常Webサーバーは起動しない。全ホスト・ストレージI/O停止排出、保持元保持、公式PGダンプから別DBへの独立復元を明示確認する。候補DBと暗号文は独立に事前配置する。ダンプを自動復元・移行・削除しない。候補と復元済み保持元の全署名・論理行・暗号文集合を照合し、DBとストレージの権限CASを実施する。

`--help` で引数を表示。接続情報は環境変数 `CistaNas__Database__ConnectionString`、保持側 `CISTANAS_V8_RETAINED_PG_CONNECTION`、S3の標準環境設定・AWS資格情報チェーンで供給し、CLI引数には載せない。候補は明示されたバケットとプレフィックス。互換S3には `--qualify-compatible-s3` を明示し、当該インスタンスのみ資格確認する。閉鎖には正確なactive WriterId/Revision と、そのactive行を含む新しい独立復元ペアが必要。不一致・旧ダンプ・停止未確認では何も解放しない。独立復元確認は運用者の責務であり、ダンプヘッダ確認だけで証明したことにはしない。

実隔離PG/SeaweedFSでstock Programのオフライン資格確認、停止未確認拒否、検査、旧revision拒否、公式新規ダンプの独立復元後の閉鎖を検証する。通常 HTTPS の準備済み V8 書き込みホストは実装済み。クライアントの新規作成選択は V8 が既定だが、PostgreSQL/S3 の書き込み資格は引き続き明示的な準備・独立検証を必要とする。クラッシュ時の自動回復・物理削除・容量解放なし。

## 復元先の書き込み権限

現行の prepare は未準備の候補専用で、コピー済みの DB admission や既存 marker を拒否します。別 DB 名・OID／S3 保存先へ以前の閉じた claim をコピーしても再起動資格になりません。明示的 PG/S3 rebind は未実装。既存 claim を削除して準備し直さず、原本・復元先の両方を保持してください。[現行運用状況](v8-current-status.ja.md) を参照。

## 受信スロット履歴を追加する直前版からの停止スキーマ移行

この移行は**同じ物理 DB と同じ S3 バケット／プレフィックスの**既に検証済み・閉鎖済み writer に限定される。別 DB 名・OID や別保存先へコピーした claim は移行も再開もできない。全 writer 停止・排出の確認、旧版の公式ダンプ＋現行暗号文＋保持差分履歴＋旧 V7 暗号文を含む独立保持ペア、全所有者の完全な独立 pin が必要。保持ペアの旧 DB、事前移行候補 DB、旧スキーマ照合用 DB はそれぞれ公式ダンプから独立して復元し、全 DB が別名・別 OID であることを確認する。接続は環境変数で明示する（`CISTANAS_V8_RETAINED_PG_CONNECTION`、`CISTANAS_V8_UPGRADE_CANDIDATE_PG_CONNECTION`、`CISTANAS_V8_UPGRADE_PROJECTION_PG_CONNECTION`）。本番接続情報を引数・記録に載せない。

`--v8-upgrade-stopped-postgresql-slot-history` は上記の旧データと署名を照合し、候補のみを事前移行、別候補を直前スキーマへ戻して旧論理行と一致することを確認する。互換 S3 の明示資格確認、immutable create と If-None-Match / If-Match、完全な旧 DB claim と両 marker を照合してから独立した耐久 intent を作成する。実 DB は保守中の claim を取得して単一の既知 migration を適用し、新旧検証結果と一致した場合だけ新しい閉鎖済み claim を確定する。サーバーは起動しない。通常の直接 HTTPS 起動は改めて全 writer gate を通過する必要がある。保守中断・不明な marker・不一致の場合は起動を停止し、保持ペア、元 DB、元 S3、intent をそのまま保存する。claim の削除や再準備による回避は禁止。中断後は `--v8-resume-stopped-postgresql-slot-history` と同じ独立保持ペア・同じ v2 intent を明示し、候補 DB と旧スキーマ照合 DB は旧ダンプから新たに別 DB へ復元する。通常 writer と区別された保守 ID、旧／新の署名済み cut、完全な live inventory、旧／保守／新の正しい順序の DB/両 marker をすべて照合する。不明・欠損・逆順の marker、別物理位置、異なる intent を拒否する。既に正確な新閉鎖済み状態の場合は検証のみ行う。自動再開・マーカー消去は行わない。 #499 と #510 の実 PostgreSQL 17.12 / SeaweedFS 4.58 の明示資格済み旧混在構成では、保守 DB 確定直後、最初の保守 marker、schema migration 直後、閉鎖 DB 確定直後、最初の閉鎖 marker の5境界で中断・通常起動拒否・誤った intent 拒否を実証しました。#510 の分離試験では境界を明示的に選択できます（統合 CI 24/24、毎回すべての境界を CI で実行するという意味ではありません）。独立した旧保持ペアを照合して正しく回復した後、同じ物理構成で通常 HTTPS の G4 書き込みと別保管先からの V7/V8 全 SHA 一致、再停止・完全閉鎖を確認しました。これは準備済み明示構成の試験であり、無条件の writer 有効化ではありません。
