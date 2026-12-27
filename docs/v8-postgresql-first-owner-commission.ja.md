# V8 PostgreSQLで最初の所有ボリュームを準備する（オフライン）

通常HTTPSの書き込み権の初期準備には少なくとも一つの独立して確認した所有ボリュームが必要。空の導入を、未確認のサーバー申告指紋で自動許可しない。

1. 既存の認証アカウントでV8署名IDを登録し、完全な公開署名指紋を別経路で確認する。
2. クライアントの `PrepareFirstOwnerCommissionDraft` は、確認済みの同じ所有者からローカルで新しいボリュームラップを作り、通信パスワードで署名する。出力は公開の `V8SignedOwnerVolumeBootstrap` JSONのみ。ボリューム/通信パスワードやGroupKeyをファイル出力しない。（この段階では設定画面からのエクスポートUIは別途。）
3. 操作者はドラフトとは**別経路で確認した** `{ "deploymentId": "GUID", "ownerId": "安定ID", "fingerprint": "64桁" }` のJSONを用意する。ドラフト内から指紋をコピーして独立確認の代用にしない。
4. PostgreSQLの全書き込みを停止・drainし、既存のclaimがない場合に限り `--v8-commission-first-postgresql-owner --signed-initial-json <絶対パス> --independent-owner-pin-json <絶対パス> --confirm-all-writers-stopped-and-drained` を実行する。明示S3互換エンドポイントには `--allow-compatible-s3` が必要。DB・ストレージの設定と資格情報は既存の環境設定から取得する。
5. 最初のボリュームと署名を原子的に登録するだけで、HTTPサーバーを開始せず、書き込みclaimを作らない。同一ドラフトの再送は初期状態の間のみ可。違う署名・別のボリューム、既存claim、非空導入は拒否。既存データを消去しない。
6. 新しい独立停止バックアップを取得し、既存の停止PG writer prepare手順で書き込み権を取得してから、通常HTTPSで起動する。

これは初期の一所有者の安全な準備手段。複数の新規所有者を既存claimへ追加する手順、設定UIの実用性確認、V8既定化は別途。実PG/S3 CIで誤ピン・別ボリューム拒否、正確な再送、writer未取得を検証する。
