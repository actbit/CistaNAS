# V8 通常HTTPS書き込みプロファイル（明示的な限定構成）

この候補は `v8-local-writer-pair.ja.md` の停止済み・独立検証された SQLite / immutable local ペアと同じ永続書き込み権限を使用します。V8 を既定にはせず、別の `NormalHttpsWriteServing` を明示的に有効にしたときだけ通常HTTPSの所有者ファイル書き込み経路を登録します。実際のデプロイメントでの有効化は別途、必要なクライアント・復元・安全性を確認してから行ってください。

- `CistaNas:V8:NormalHttpsWriteServing:Enabled=true`。`NormalLocalWriteServing` と `NormalReadServing` は無効にします。
- `PreviousWritersStopped=true`、既存の独立確認済み所有者ピン一覧、正確な作業 DB / ストレージ、別途準備済みの閉じた永続権限が必須です。
- `ListenAddress` に明示的な単一のユニキャスト IP アドレス、`ListenPort` にポート番号を設定します。ワイルドカードのアドレス・ホストは許可しません。`AllowedHosts` に証明書と一致するホストを明示してください。直接HTTPSのみを対象とし、リバースプロキシ・HTTP・転送ヘッダーによるTLS終端はこの限定構成には含めません。
- `CertificatePath` はTLS証明書PFXの絶対パス、必要なら `CertificatePassword` をサーバー側で指定します。クライアントの通常TLS検証を変更する必要はありません。
- 新しい通常の scoped owner wire は private loopback wire とは別の経路・能力識別子です。認証された現在アカウント・署名指紋・導入ID・ボリューム・epoch・ファイルが一致する前に書き込みません。通常HTTPSクライアントがprivate経路へ後退することはありません。専用の上限付き転送レート枠を使います。
- 検証済み通常書き込みモードでは、初回の暗号化下書きと既存ファイルの同名アトミック置換も使用できます。初回下書きは明示的な予約上限（保持済み初回ファイル4本、1本あたり既存の16MiB相当の上限、暗号化候補16個）を適用します。完了済み予約も保持・課金され、自動削除や容量解放は行いません。切断時のペア検証上限も別に適用されるため、無制限の運用や自動回収を保証しません。
- この構成は既存の検証済みV8ボリュームのファイル更新だけです。新規ボリューム、署名登録、スロット・共有変更、保管庫、legacy / WebDAV の書き込みは有効にしません。

Linux FUSEの明示的な通常書き込みモードは、対応するサーバーの認証済み能力が確認できる場合に限って使用できます。

```text
cistanas-fuse --v8-owner-normal-read-write <https-origin> <username> <deployment-guid> <volume-guid> <independently-confirmed-owner-fingerprint> <empty-private-mount-directory>
```

アカウント・ボリューム・通信用パスワードは明示的な端末入力で、ディスクに保存しません。通常のTLS検証・署名の照合・マウントの直接I/Oを維持します。正常終了時はアクティブな書き込みを排出して署名付き切断点を検証し、DB・ストレージの閉じた権限を一致させます。異常終了や不一致を自動で解除しません。
