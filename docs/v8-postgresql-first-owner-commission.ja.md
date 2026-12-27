# V8 PostgreSQL 初回所有ボリューム登録（サーバー保存）

通常の HTTPS 書き込み権を準備する前の、最初の独立確認済み所有ボリュームの登録。利用者に署名済み JSON の保存やファイル移送は求めない。通常の V8 新規ボリューム作成操作でクライアントが RAM 内だけで鍵を生成・ラップ・署名し、HTTPS でサーバーへ送信する。サーバーは暗号化済みの鍵ラップと署名を PostgreSQL に保存する。通信／ボリュームパスワードと平文 GroupKey は送らない。

1. 正規の認証アカウントと V8 署名 ID を登録し、完全な公開鍵指紋を信頼できる別経路で照合する。独立ピンはサーバー自身が提示した情報のコピーを信頼根拠にしない。
2. すべての他の writer を停止・drain し、未 claim の PostgreSQL と immutable-create/conditional-request 対応 S3 を準備する。`CistaNas:V8:FirstOwnerCommissionServing` の `Enabled`、`PreviousWritersStopped`、独立確認した `OwnerId`/`OwnerFingerprint`、`ListenAddress`/`ListenPort`、`CertificatePath`/`CertificatePassword` と正しい `V8:DeploymentId`、HTTPS ホスト allowlist を設定する。互換 S3 には `CompatibleS3OptIn` が必要。既存通常 writer、読取 profile、旧データ面、バックアップジョブ、Vault などとは併用しない。
3. 初回登録 profile に通常ログインし、最初の署名付き V8 所有ボリュームを作成する。同じ署名済み作成 API の正確な再送は同じ登録として確認できる。異なるボリューム、未確認の所有者、改ざんされた署名、既存 claim では拒否する。ファイルのマウント・書き込みや外部共有はまだ利用できない。
4. 登録 profile を停止し、新しい独立した停止 PostgreSQL/S3 ペアを取得・復元検証して既存の writer prepare 手順で資格を取得する。初回 profile を無効にして通常 HTTPS writer を起動すると通常ボリューム操作が使える。

既存のオフラインコマンドは運用者向けの互換経路であり、通常ユーザー向けの導入手順ではない。ローカルの署名 JSON 保存 UI を提供しない。初回登録は writer の資格取得や V8 の既定化を自動で主張しない。
