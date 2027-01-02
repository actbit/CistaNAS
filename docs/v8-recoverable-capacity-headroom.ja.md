# V8 厳格通常書き込みの停止時検証容量

厳格署名モードでは起動前に既存の独立検証済みペアの参照暗号文を計数し、その実測に全通常保存経路の最大追加予約量を加えた値が明示的な検証バイト予算内であることを確認する。新規ボリューム作成が可能な場合は将来の最大8ボリュームで計算する。足りない場合はDB・オブジェクトストアの書き込み権を取得しない。

追加予約量はインライン、逐次、初期オーバーレイ、差分の保持上限を合算する。オーバーレイと最終逐次データの二重計数や既存の予約との重複を含む保守的な余裕であり、実際のディスク使用量や解放可能容量ではない。未完了・期限切れを理由に容量を戻さない。従来の明示的な互換モードの設定は変更しない。

検証例: MaxInitialFileBytes=33554432、MaxRetainedInitialRoots=4、VerificationMaxCiphertextBytes=8589934592、VerificationTimeoutSeconds=300。停止時のオペレーターも同一の --max-ciphertext-bytes と --verification-timeout-seconds を指定する。既存の切断面が大きい場合は追加余裕が必要。検証予算は転送時間の保証ではなく、最大ファイル数、履歴数、保持予約数の上限は別途適用される。既定化、無制限保存、未検証ログの切り捨て、物理削除や容量クレジットを有効にしない。

検証: 非空の停止済み実PostgreSQL/SeaweedFSペアで既存参照＋予約余裕不足を拒否し両方のマーカーが不変であること、通常HTTPSで18MiB超のG1を保存・読み戻し、G2への縮小後も独立復元先でG1とG2の全バイト一致を確認する。

## 容量末尾の実回帰（2027-01-02）

[7系統の実回帰](https://github.com/actbit/CistaNAS/actions/runs/53290816968) で実 SQLite/local と PostgreSQL/SeaweedFS の暗号文容量境界を確認した。残0/1 Bまでの保存は正確な receipt を持ち、1 B 超過は admission・ordinal・receipt を追加せず旧確定 G1 と物理オブジェクト集合を保持した。通常 HTTPS SQLite の残0/1 B も HTTP 409 と適正量の確定、独立 G1/G2 全 SHA を確認した。実 DB/S3 の物理容量枯渇とは別で、検証予算・保守時余裕を不要にするものではない。

## 同時予約と大容量実測（2027-01-02）

[実 PG/S3 同時作成](https://github.com/actbit/CistaNAS/actions/runs/53295597043) で同一名前への二つの予約を競合させ、一方のみを確定し他方は HTTP 409、本文取得・stage・admission・receipt なし。独立復元3ファイルの SHA 一致。明示的に拡大した容量と停止時検証予算の [4GiB+1 B 実 Linux FUSE](https://github.com/actbit/CistaNAS/actions/runs/53295591263) は G1–G3 を独立復元した。これらは上限値を既定で引き上げるものではない。

追加の [PG/S3 root 上限](https://github.com/actbit/CistaNAS/actions/runs/53308562109) と [SQLite 固定世代・再送](https://github.com/actbit/CistaNAS/actions/runs/53308568732)（`f859aa389`）では、64 root の独立復元と65件目の書込前拒否、旧 G1/G2 固定読取・同一 receipt・独立 SHA を確認。[S3 実容量枯渇](https://github.com/actbit/CistaNAS/actions/runs/53311772158) は初回・更新時とも旧確定状態を保全。初回試験は容量解放直後の G2 再送が HTTP 500 で失敗し、変更なしの再実行で同一暗号文再送と独立 G1/G2・現行 G3 SHA が一致した。容量回復後の即時再開・所要時間は未保証。

[容量再送の診断追加 #529](https://github.com/actbit/CistaNAS/pull/529) は試験コードのみで、従来の即時再送・期待 HTTP 200 を変えない。[初回・更新容量試験](https://github.com/actbit/CistaNAS/actions/runs/53322470137) は3/3、容量解放後の両再送は HTTP 200。さらに [master `2b53b936` の DB/S3 4系統](https://github.com/actbit/CistaNAS/actions/runs/53329474144) は14/14 TRX 成功（SQLite 実切断前後・読取専用・書込ロック・実 ENOSPC、PG 読取専用・確定後応答喪失、S3 実 ENOSPC と実 GUI 試験）。確定前は旧 G1・receipt 未発行、確定済み応答喪失は同一 receipt、同一操作再送と独立復元 SHA 一致。S3 更新の解放直後再送も HTTP 200。ただし非200時の新診断は未実行、過去の再送失敗の原因および回復時間は未確定。writer gate・本番再送・復旧機能に変更なし。
