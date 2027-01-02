# バックアップの収録と復元の確認

- 同じ CistaNAS サーバープロセス内では、通常ボリュームのチャンクのアップロード・部分更新・削除と自動バックアップを排他する。別プロセスの書き込みまでは止めないため、複数ノードが同じ保存先を使う構成では、厳密な復元点を取る間は他ノードの書き込みも止める。

- `Backup:IncludeDatabase=true` のとき、ローカル SQLite は通常のファイル保存先がローカルかオブジェクトストレージかに関係なく、整合したコピーを `database/database.sqlite` に作成する。クラウド SQLite は同期済み DB オブジェクトを `objects/` 以下に収録する。収録の有無は manifest の `databaseIncluded` で確認する。PostgreSQL は別途 DB バックアップが必要。
- `Backup:IncludeDatabase=false` ではローカル・クラウドとも SQLite DB を自動バックアップに収録しない。クラウド SQLite の通常運用の同期自体を止める設定ではない。修正前に作成した世代は書き換わらないため、対象設定で作った旧世代の収録内容は別途確認する。
- DB にはサーバー用 Data Protection キーリングも保存される。普段はコンテナを再作成しても同じ DB を保持する。障害から復元するときは保護されたレコードと対応するキーリングを含む DB を用意する。バックアップは機密としてアクセスを制限し、保存先で暗号化する。サーバーのキーリングはクライアントの E2EE 鍵とは別。
- テストでは検証用の元 DB を切り離し、新しい DB ファイル・サービスプロバイダーで合成レコードが復号可能か、ファイルの SHA-256 が一致するかを確認する。DB 除外時は、同じファイルの SHA-256 が一致しても元のキーリングがないため合成レコードの復号は失敗する。オブジェクトストレージはローカルのテスト代替であり、実際のクラウドや製品の全復元手順の試験ではない。

## V8 署名済み停止ペア（混在を含む）

通常自動バックアップや別時点の pg_dump だけでは V8 の同一 cut を保証しません。SQLite/local 標準 binding または明示 PG/S3 writer では、停止・ドレイン、全所有者 pin、確定世代・DB 論理 cut・参照暗号文の長さと SHA、混在時の V7/V8 両領域を検証する必要があります。停止未確認や稼働中の第二プロセスは拒否し、既存ペアを保持します。別ホストへの復元後認証／書込許可の再設定は、内容の独立復元検証とは別です。#517 の [PG/S3 独立復元コピー検証](v8-postgresql-writer-operator.ja.md) は論理 cut と全物理オブジェクト集合を照合するだけで、書込資格を付与せず、コピーや claim を変更しません。詳細は [V8 現行運用](v8-current-status.ja.md) と [混在停止ペア](v8-mixed-admission.ja.md)。

## 障害と独立復元の追加実証（2027-01-02）

[DB/S3 障害4系統](https://github.com/actbit/CistaNAS/actions/runs/53288677951) と [容量・DB・受信者7系統](https://github.com/actbit/CistaNAS/actions/runs/53290816968) は、確定前後切断・実 DB/保存領域枯渇・条件付き S3 衝突・容量境界で旧確定データや receipt を保全し、正確な操作の再試行と別保管先での全 SHA 一致を確認した。実 PG/S3 の別 DB と別バケット／prefix への移行・通常ログイン・writer 資格の再設定を実装したものではない。復旧機能は既存機能と回帰の評価後に追加する予定。

追加の [SQLite](https://github.com/actbit/CistaNAS/actions/runs/53298516855)・[PG/S3](https://github.com/actbit/CistaNAS/actions/runs/53298511711) 順序外書込みと [#526](https://github.com/actbit/CistaNAS/pull/526) の実 Windows/Linux 競合は不完全・敗者の確定を拒否し、各 G1–G3 の独立 SHA を照合した。[4GiB+1 B 実 Linux FUSE/PG/S3](https://github.com/actbit/CistaNAS/actions/runs/53295591263) は明示大容量プロファイルの同一ファイル各3世代を独立復元できた。別 DB/別保存先の復元先に書き込み権を自動移行する機能とは別。

追加の [PG/S3 root 上限](https://github.com/actbit/CistaNAS/actions/runs/53308562109) と [SQLite 固定世代・再送](https://github.com/actbit/CistaNAS/actions/runs/53308568732)（`f859aa389`）では、64 root の独立復元と65件目の書込前拒否、旧 G1/G2 固定読取・同一 receipt・独立 SHA を確認。[S3 実容量枯渇](https://github.com/actbit/CistaNAS/actions/runs/53311772158) は初回・更新時とも旧確定状態を保全。初回試験は容量解放直後の G2 再送が HTTP 500 で失敗し、変更なしの再実行で同一暗号文再送と独立 G1/G2・現行 G3 SHA が一致した。容量回復後の即時再開・所要時間は未保証。 独立復元の確認は通常復旧機能の実装完了を意味しない。

[容量再送の診断追加 #529](https://github.com/actbit/CistaNAS/pull/529) は試験コードのみで、従来の即時再送・期待 HTTP 200 を変えない。[初回・更新容量試験](https://github.com/actbit/CistaNAS/actions/runs/53322470137) は3/3、容量解放後の両再送は HTTP 200。さらに [master `2b53b936` の DB/S3 4系統](https://github.com/actbit/CistaNAS/actions/runs/53329474144) は14/14 TRX 成功（SQLite 実切断前後・読取専用・書込ロック・実 ENOSPC、PG 読取専用・確定後応答喪失、S3 実 ENOSPC と実 GUI 試験）。確定前は旧 G1・receipt 未発行、確定済み応答喪失は同一 receipt、同一操作再送と独立復元 SHA 一致。S3 更新の解放直後再送も HTTP 200。ただし非200時の新診断は未実行、過去の再送失敗の原因および回復時間は未確定。writer gate・本番再送・復旧機能に変更なし。
