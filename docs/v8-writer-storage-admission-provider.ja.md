# V8 ストレージ側 writer marker の基礎

ローカル V8 writer と同じ予約 marker キーを使う、限定的なプロバイダー別の読み取り・CAS。canonical server の marker や qualification を流用しない。S3 の互換エンドポイントでは immutable-create の既存明示条件と、別の V8 probe による条件付き作成・置換・古い ETag の拒否を両方要求する。普通の S3 互換設定に immutable-create を付与しない。marker は資格確認前でも長さ上限・ETag を確認して読み取れるが、資格確認前の mutation は拒否。無条件の書き込み、削除、TTL、自動復旧は行わない。

実 SeaweedFS の独立 CI プレフィックスで二つのインスタンスによる同時作成・同時更新で勝者が一つ、古い値の拒否、再インスタンス後の永続性、canonical marker の不変、通常設定の書き込み禁止を検証する。ローカル同等テストも含む。この段階はストレージ primitive のみで、PostgreSQL の DB 側 claim、停止済み paired backup、通常 Program の startup/activation、互換ストレージ本番 immutable の qualification はまだ変更しない。
