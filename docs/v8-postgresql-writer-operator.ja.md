# PostgreSQL＋S3/SeaweedFS V8停止書き込み権オペレーター

`--v8-prepare-stopped-postgresql-writer` / `--v8-inspect-stopped-postgresql-writer` / `--v8-close-stopped-postgresql-writer`。通常Webサーバーは起動しない。全ホスト・ストレージI/O停止排出、保持元保持、公式PGダンプから別DBへの独立復元を明示確認する。候補DBと暗号文は独立に事前配置する。ダンプを自動復元・移行・削除しない。候補と復元済み保持元の全署名・論理行・暗号文集合を照合し、DBとストレージの権限CASを実施する。

`--help` で引数を表示。接続情報は環境変数 `CistaNas__Database__ConnectionString`、保持側 `CISTANAS_V8_RETAINED_PG_CONNECTION`、S3の標準環境設定・AWS資格情報チェーンで供給し、CLI引数には載せない。候補は明示されたバケットとプレフィックス。互換S3には `--qualify-compatible-s3` を明示し、当該インスタンスのみ資格確認する。閉鎖には正確なactive WriterId/Revision と、そのactive行を含む新しい独立復元ペアが必要。不一致・旧ダンプ・停止未確認では何も解放しない。独立復元確認は運用者の責務であり、ダンプヘッダ確認だけで証明したことにはしない。

実隔離PG/SeaweedFSでstock Programのオフライン資格確認、停止未確認拒否、検査、旧revision拒否、公式新規ダンプの独立復元後の閉鎖を検証する。通常 HTTPS の準備済み V8 書き込みホストは実装済み。クライアントの新規作成選択は V8 が既定だが、PostgreSQL/S3 の書き込み資格は引き続き明示的な準備・独立検証を必要とする。クラッシュ時の自動回復・物理削除・容量解放なし。

## 復元先の書き込み権限

現行の prepare は未準備の候補専用で、コピー済みの DB admission や既存 marker を拒否します。別 DB 名・OID／S3 保存先へ以前の閉じた claim をコピーしても再起動資格になりません。明示的 PG/S3 rebind は未実装。既存 claim を削除して準備し直さず、原本・復元先の両方を保持してください。[現行運用状況](v8-current-status.ja.md) を参照。
