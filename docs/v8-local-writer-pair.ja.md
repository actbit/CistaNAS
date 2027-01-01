# V8 ローカル書き込みの停止済みペア準備・再バインド（明示的な検証用）

この経路は既存の署名検証済み V8 ボリュームだけを対象とする、SQLite + immutable local の限定ローカル書き込みプロファイルです。通常の配備では無効です。外部接続、WebDAV、既存の V7/legacy の書き込み、ボリューム作成、署名登録、共有スロットの変更、保管庫は有効化しません。通常の自動バックアップを代替するものでもありません。

## 初回準備

1. **すべてのサーバー・書き込み・保守処理を停止し、プロバイダー処理の完了を確認**してください。停止宣言は運用者の責任で、コマンド自体はプロセスの強制停止や分散ロックを行いません。
2. 既存 `--v8-backup-stopped-sqlite-pair` で、完全な署名付きボリューム切断点を指定して独立した二つのペアを用意します。片方は保持する原本、もう片方は新規の作業候補です。既存のペアへの上書きは行いません。各 `cuts.json` は `deploymentId`, `volumeId`, `keyEpoch`, `catalogRevision`, `ownerId`, `ownerFingerprint` の完全な配列です。所有者の指紋は別経路で確認した64桁の値を使います。
3. 明示的な準備コマンドを実行します。

```text
dotnet CistaNAS.Web.dll --v8-prepare-stopped-local-writer --retained-pair <絶対パス> --candidate-pair <絶対パス> --cuts-json <絶対パス> --confirm-all-writers-stopped --confirm-source-retained
```

この処理は作業候補だけに役割マーカーと DB・オブジェクトストアの永続的な一致した閉じた書き込み権限を作ります。保持原本は変更しません。途中の失敗、二重実行、別のマーカー、未分類の保存、署名・暗号化オブジェクトの不一致があれば拒否します。失敗時にマーカーや権限を手動で消さないでください。

## 限定ローカル起動

`CistaNas:V8:NormalLocalWriteServing:Enabled=true`、`PreviousWritersStopped=true`、`LoopbackPort`、TLS PFX の絶対 `CertificatePath`（必要なら `CertificatePassword`）、完全な `Volumes` の `VolumeId`, `Epoch=1`, `OwnerId`, `OwnerFingerprint` を設定します。`CistaNas:V8:DeploymentId` と作業候補の `DataRoot`、正確な `database.sqlite` の絶対パス、SQLite/local immutable を設定し、既存バックアップ・署名登録・スロット・保管庫・他の専用プロファイルは無効にします。現行のリビジョンは、確定した閉じた権限と署名・オブジェクトセットの一致を確認した上で取得されます。作成時の古いリビジョンに固定されません。TLS 検証は通常どおり必要で、接続先は数値ループバック HTTPS のみです。

正常終了時は、すべての登録済み書き込み経路の新規受付を止め、進行中の処理が完了してから、確定した署名付き新切断点を再検証して両側の権限を閉じます。中断、DB・ストレージの不一致、不完全な保存、検証失敗時に期限切れとして解除しません。

## 中断した一致済みのアクティブ権限の復元

外部のすべてのライターを停止し、原本を保持した場合だけ、状態を調べます。

```text
dotnet CistaNAS.Web.dll --v8-inspect-stopped-local-writer --workspace <保持原本の絶対パス> --confirm-all-writers-stopped
```

`storageMatches=true` と、アクティブな `writerId`、`revision` が明示的に一致する場合に限り、現在の完全な署名付き切断点で作成した新しい独立ペアに再バインドできます。原本の権限はアクティブなまま保持し、原本を再起動できない状態に残します。閉じている原本からの権限移譲、片側だけの不一致、未分類の中断保存はこのコマンドでは復旧しません。

```text
dotnet CistaNAS.Web.dll --v8-rebind-stopped-local-writer --retained-pair <絶対パス> --candidate-pair <新規独立ペアの絶対パス> --cuts-json <現在の署名済み切断点> --expected-writer-id <確認済みGUID> --expected-revision <確認済みGUID> --confirm-all-writers-stopped --confirm-source-retained
```

再バインドは作業候補の新しい閉じた権限を準備するだけで、起動も物理削除・容量解放・旧原本の解除もしません。運用環境の実際の全ファイル読み戻し・独立復元検証は別途必要です。

## 準備済み標準ローカル構成との区別

現行の StandardLocal は初回署名済み作成・V7/V8 共存・通常 Program 起動の別経路です。上記の限定専用 pair と同じ運用手順ではありません。[標準構成の現在の運用条件](v8-current-status.ja.md#標準-sqlitelocal-の運用) を参照してください。
