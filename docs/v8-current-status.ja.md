# V8 現行実装・検証状況（2027-01-02）

この文書は運用者・利用者向けの入口です。設計は [V8 ボリュームスロット](CistaNAS-v8-volume-slots-design.md)、個別の境界や試験は [ドキュメント索引](README.md) を参照してください。ここではマージ済みの実装と実証済みの条件を区別します。

## 現行の選択

| 項目 | 実装・確認範囲 |
| --- | --- |
| V7 | 同一サーバーの既存 V7 を保持。自動変換なし。 |
| V8 | 新規作成はデスクトップ・Android・ブラウザで V8 が既定。未準備でも V8 の案内を優先し、旧方式の作成は明示的な別選択。未準備では V8 書き込みを許可しない。 |
| SQLite/local | 準備済み StandardLocal binding は通常 Program 起動で署名付き V8 新規作成・ファイル保存・V7 共存を提供。署名 ID 登録・受信スロット作成・受信スロットの署名付き変更（対応する使用中スロットを含む）・添付／取消を通常 HTTPS で提供。任意保管庫も通常 HTTPS 経路で利用可能（アカウント単位・既定オフ・手動解除）。 |
| PostgreSQL/S3 | 明示した準備と閉じた writer claim を要する通常 HTTPS 経路。条件付き S3 と独立復元を維持。 |
| Windows / Linux | 対応クライアントの実 Dokan / FUSE 読み書き・再マウント・独立復元を確認。個別の上限・OS 意味論は別途。 |
| Android / ブラウザ | 通常 HTTPS ログイン・署名付き作成、ファイル選択・保存・共有解除を個別に確認。動画・ロック復帰など未完了条件あり。 |
| macOS / WebDAV / SMB3 | macFUSE/Finder 実書き込みは保留。WebDAV の E2EE と SMB3 は対象外。 |

## 標準 SQLite/local の運用

1. 新設の隔離された環境では `CistaNas:V8:StandardLocal:FirstSetup` の明示設定による初回準備を行う。新しい保存先の確認、既存 writer 停止、ループバック HTTPS、証明書、アカウント登録、独立確認済み所有者 ID と完全な署名指紋、初回署名済みボリュームを必要とする。
2. 初回登録済み構成を通常起動する時は SQLite/local、同じ DB、legacy root と兄弟ディレクトリ `<DataRoot>.v8`、両者から分離した `StandardLocal:BackupRoot`、`StandardLocal:VolumePins`、ホスト許可リスト、直接 HTTPS、適切な JWT 署名鍵、閉じた binding を確認する。通常自動バックアップ・他の限定 writer/maintenance プロファイルとの併用は拒否する。旧モードを無理にオンにする必要はない。
3. 既存の署名済み集合と停止ペアを再検証し、通常の利用者経路でファイル保存・署名付き追加を行う。追加作成と予約には明示の独立検証予算と確定済み所有者ピンが必要。署名登録・受信スロット作成・スロット変更・添付／取消は、既存の active binding を確認した通常 HTTPS 経路で利用できる。スロットの変更は本人が署名した次世代ポリシーと現世代・ダイジェストの一致を要求し、KEM 鍵・salt・導出バージョンは固定する。保持世代対応のサーバー API は有効添付を添付時の署名済み世代に保持し、旧世代での新規添付や取消済み再送を拒否する。追加 capability `X-CistaNAS-V8-Slot-Active-Edit: retained-v1` がある場合のみ使用中の編集 UI を提供し、旧 capability `unused-v1` は維持する。#497 の実通常 HTTPS 試験では未使用スロット変更→添付と3世代の独立復元を確認（CI 24/24）。スロット編集 UI はデスクトップ・Android・ブラウザで認証済み対応 capability がある場合に表示する。現世代の署名済み内容をレビューし、変更後の全所有者を別経路で再照合し、通信用署名パスワードで署名する。スロットパスワードを再設定しない。#500 の実 Chromium 通常起動・未使用スロット変更・同一 KEM／署名読み戻し・独立ファイル復元を確認した（ブラウザ54/54、CI24/24）。#502 の実 Windows と Chromium で編集・同一 KEM・独立署名検証と復元を確認（CI 24/24）。#505 の実 Windows と Chromium で使用中の編集・既存受信データの全 SHA・保持署名と鍵・独立復元を確認。使用中編集は既存添付を解除せず、利用中数を下回る上限を拒否する。Android の編集実 UI は今後の対象。各変更で DB の exact active claim をトランザクション内に束縛し、旧／V8 両保存先 marker を照合する。署名 ID・スロットは各4096、保持リンクは32768の検証上限を維持する。任意保管庫はこの標準 binding でも有効だが、各アカウントの明示同意が必要で既定オフ・手動解除を維持する。暗号文の形式、同意改訂、既存 active claim と両 marker を確認し、同意・暗号文レコードの上限は各4096とする。旧同意による書き込みは拒否し、無効化は暗号化済み内容を自動削除しない。標準の上限は無制限ではない。初回／変更の容量設定は [通常HTTPS書き込み](v8-normal-https-writer.ja.md) と [検証容量](v8-recoverable-capacity-headroom.ja.md) を参照。
4. 書き込み中・停止未確認・部分 claim・欠落オブジェクト・異なる識別子は拒否。正常停止で確定した世代の独立ペアを作成し、DB と暗号文・署名を検証して閉鎖する。

旧専用 SQLite プロファイルと標準 mixed binding は同一ではありません。[限定ローカルペア操作](v8-local-writer-pair.ja.md) の rebind を標準混在ペアの無条件復元開始に流用しないでください。

## PostgreSQL/S3 の運用

以下は必須条件です。

- 明示的な PostgreSQL ホスト・DB 接続、明示的な S3 バケットと空でない prefix。V7/V8 混在では両者のバケットを分ける。
- immutable create と `If-None-Match` / `If-Match` の実資格確認（互換 S3 の個別明示設定を含む）。
- 安定した導入 ID、完全な独立所有者 pin 集合、停止済み・ドレイン済み writer、直接 HTTPS、独立復元で検証済みの閉じた claim。
- 初回署名作成と独立空 DB への取得・準備後、明示的に `NormalPostgreSqlWriteServing` を有効化する。署名必須共存は [混在三面資格](v8-mixed-admission.ja.md) と [署名必須通常運用](v8-strict-signed-normal-writer.ja.md) に従う。
- 停止時に active のまま保持し、新しい独立 PG dump/restore と両オブジェクト領域の一致を確認して正確な WriterId/Revision を指定し close。古いバックアップ・停止未確認・部分 claim では閉鎖しない。
- 独立復元の内容検証と、別 DB・別 S3 バケット／prefix で通常稼働することは別の条件。現行 prepare は複製済み claim を拒否し、DB OID と保存先に束縛された claim をそのまま引き継げない。PG/S3 の明示的な安全な復旧再バインドは未実装。元・復元先の claim を消去して起動しない。安全な別復元先での通常認証も追加検証対象。

[PG writer オペレーター](v8-postgresql-writer-operator.ja.md)、[停止ペア](v8-offline-postgresql-pair.md)、[バックアップと復元](backup-recovery-checks.ja.md) を参照してください。

## データ保全と検証

ファイル単位の世代・操作 ID と短い確定トランザクション、暗号化チャンクの不変保存を前提とする。旧世代の参照を壊さず、競合時に一方だけ確定させ、切断後は同じ操作 ID の結果を再確認する。全 SHA 照合は独立復元先で実施する。証明のない削除・履歴解放・上限超過の公開はしない。旧世代の追加履歴は明示的な保管方式と予算を要する。

マージ済みの実例（合成データ・隔離環境）：

- [#485](https://github.com/actbit/CistaNAS/pull/485) PostgreSQL/SeaweedFS 実 G2 転送中の停止未確認バックアップ拒否、DB・両ストア・claim 保全、G3 独立復元。
- [#486](https://github.com/actbit/CistaNAS/pull/486) SQLite/local 実 G2 ステージ後の別 Program 起動拒否、先行バックアップ保持、G1–G3 独立復元、CI 24/24。
- [#436](https://github.com/actbit/CistaNAS/pull/436) Windows Dokan/Linux FUSE 実マウント・世代と独立復元。全ての物理チャンク変更条件を一律に合格とはしない。
- [#484](https://github.com/actbit/CistaNAS/pull/484) Android の隔離実エミュレーターで合成 pinned viewer の実 keyguard、再生停止、解除後の手動再生、同一 PID とキャッシュ解放。通常の認証済み受信者動画ロックは別の試験。
- [#486 の Linux CI](https://github.com/actbit/CistaNAS/actions/runs/53123610877) の独立 SQLite V8 read-only pair で別 stock HTTPS プロセス、所有者・受信者の新規ログイン、署名・スロットと全 SHA 一致。物理別ホストおよび PG/S3 混在の復元先ログインを証明するものではない。

個別の回帰ケースに対する実試験は継続中です。個別合格や CI 成功だけではリリース合格や製品全体の完成を意味しません。

## 残る要件

- 全リスク台帳の部分確認を解消。異常系、実 UI、性能、独立復元を継続。
- 未準備環境から初期設定を完了する運用手順、標準 SQLite/local の任意保管庫と受信者管理の各実クライアント経路の評価。V8 の既定選択と書き込み許可は別に扱い、安全条件は維持する。
- PG/S3 の独立復元後の通常認証と安全な再稼働、標準起動の書き込み準備手順の統合。
- 既存 V8 所有者ボリュームのパスワード変更、すべてのクライアントでの認証済みプレビューや保管庫利用経路、Mac 実マウント（保留）。
- 秘密鍵・パスワード・JWT は平文永続化しない。任意のアカウント単位 E2EE 保管庫のみ暗号化保存、既定オフ、手動解除、ログイン用パスワードは対象外。

### 受信スロット保持世代と直前版からの導入（#499 の変更範囲）

使用中の受信スロットのポリシー編集は、従来の明示取消とは別操作であり、添付時の署名済み世代を保持するサーバー側経路を追加する。旧世代で新規添付は許可しない。署名済み既存添付の厳密一致の再送のみ読取専用で確認し、取消済みを復活させない。新しい世代の UI は #505 の実 Windows と Chromium で確認済み（CI 24/24）。Android 実操作は別途検証する。直前版 SQLite/local および明示資格済み PG/S3 では完全な独立停止ペア・所有者 pin・同じ物理位置の旧閉鎖済み claim を要求する移行を追加する。未確認状態や別物理位置では書き込み再開を拒否する。明示的な同一 v2 intent の停止回復は、通常 writer と区別した保守 claim で旧／新の独立検証と marker の正しい順序を再確認する。旧版の実 SQLite/local では8境界、実 PostgreSQL 17.12 / SeaweedFS 4.58 では最初の保守 marker・スキーマ変更直後・最初の閉鎖 marker の3境界で中断を検証。通常起動・相違する intent を拒否し、同一 intent による回復、V7/V8 の独立復元と全 SHA 一致を確認した。SQLite G3、PG/S3 G4 の通常 HTTPS 書き込みを回復後に実証した（#499 CI 24/24）。保持元・旧 V7・V8 履歴を削除しない。[PG/S3 停止スキーマ移行](v8-postgresql-writer-operator.ja.md)。
