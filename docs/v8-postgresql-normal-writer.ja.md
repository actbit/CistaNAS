# PostgreSQL/S3の既存V8ボリューム・通常HTTPS書き込み（明示的資格確認）

`NormalPostgreSqlWriteServing.Enabled` は既定false。準備済み二面権限、完全な独立所有者ピン、明示停止確認、TLS証明書・直接unicast IP・ホスト許可リスト、PostgreSQL＋不変S3を要求する。互換S3は同プロファイルの `CompatibleS3OptIn` により個別の条件付き操作検証を実行する。従来のローカル／read-only／private／canonical／legacy／setup／署名・ボリューム作成／共有作成、プロキシを併用しない。通常クライアントの既存署名付きボリュームの読み書き・世代・名前操作を既存のHTTPSハンドラーに接続する。DB自動移行・GC・新規ジョブは行わない。

ホスト停止時、同じwriter drainで完了を待ち、active権限を保持する。新しい独立PGダンプ・復元・暗号文セットが必要なので同プロセスで自動閉鎖せず、明示オフラインcloseを行う。activeの再起動は拒否。実隔離PG/SeaweedFSのstock Programで証明書ピン付きHTTPSログイン・既存ファイル読戻し・2MiB超G1/G2アップロードと全バイト一致・正常停止・active再起動拒否・新規独立復元とfresh closeを検証する。全クライアントの実マウント・動的control plane・実用確認前の既定化は行わない。
