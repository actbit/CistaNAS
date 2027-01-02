# V8 厳格通常書き込みの停止時検証容量

厳格署名モードでは起動前に既存の独立検証済みペアの参照暗号文を計数し、その実測に全通常保存経路の最大追加予約量を加えた値が明示的な検証バイト予算内であることを確認する。新規ボリューム作成が可能な場合は将来の最大8ボリュームで計算する。足りない場合はDB・オブジェクトストアの書き込み権を取得しない。

追加予約量はインライン、逐次、初期オーバーレイ、差分の保持上限を合算する。オーバーレイと最終逐次データの二重計数や既存の予約との重複を含む保守的な余裕であり、実際のディスク使用量や解放可能容量ではない。未完了・期限切れを理由に容量を戻さない。従来の明示的な互換モードの設定は変更しない。

検証例: MaxInitialFileBytes=33554432、MaxRetainedInitialRoots=4、VerificationMaxCiphertextBytes=8589934592、VerificationTimeoutSeconds=300。停止時のオペレーターも同一の --max-ciphertext-bytes と --verification-timeout-seconds を指定する。既存の切断面が大きい場合は追加余裕が必要。検証予算は転送時間の保証ではなく、最大ファイル数、履歴数、保持予約数の上限は別途適用される。既定化、無制限保存、未検証ログの切り捨て、物理削除や容量クレジットを有効にしない。

検証: 非空の停止済み実PostgreSQL/SeaweedFSペアで既存参照＋予約余裕不足を拒否し両方のマーカーが不変であること、通常HTTPSで18MiB超のG1を保存・読み戻し、G2への縮小後も独立復元先でG1とG2の全バイト一致を確認する。

## 容量末尾の実回帰（2027-01-02）

[7系統の実回帰](https://github.com/actbit/CistaNAS/actions/runs/53290816968) で実 SQLite/local と PostgreSQL/SeaweedFS の暗号文容量境界を確認した。残0/1 Bまでの保存は正確な receipt を持ち、1 B 超過は admission・ordinal・receipt を追加せず旧確定 G1 と物理オブジェクト集合を保持した。通常 HTTPS SQLite の残0/1 B も HTTP 409 と適正量の確定、独立 G1/G2 全 SHA を確認した。実 DB/S3 の物理容量枯渇とは別で、検証予算・保守時余裕を不要にするものではない。

## 同時予約と大容量実測（2027-01-02）

[実 PG/S3 同時作成](https://github.com/actbit/CistaNAS/actions/runs/53295597043) で同一名前への二つの予約を競合させ、一方のみを確定し他方は HTTP 409、本文取得・stage・admission・receipt なし。独立復元3ファイルの SHA 一致。明示的に拡大した容量と停止時検証予算の [4GiB+1 B 実 Linux FUSE](https://github.com/actbit/CistaNAS/actions/runs/53295591263) は G1–G3 を独立復元した。これらは上限値を既定で引き上げるものではない。
