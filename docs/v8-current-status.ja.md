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
| Android / ブラウザ | 通常 HTTPS ログイン・署名付き作成、ファイル選択・保存・共有解除を個別に確認。受領動画の実 Android keyguard 停止・手動復帰を個別確認。物理端末、Windows 無音 MP4 の反復シーク等は別途。 |
| macOS / WebDAV / SMB3 | macFUSE/Finder 実書き込みは保留。WebDAV の E2EE と SMB3 は対象外。 |

## 標準 SQLite/local の運用

1. 新設の隔離された環境では `CistaNas:V8:StandardLocal:FirstSetup` の明示設定による初回準備を行う。新しい保存先の確認、既存 writer 停止、ループバック HTTPS、証明書、アカウント登録、独立確認済み所有者 ID と完全な署名指紋、初回署名済みボリュームを必要とする。
2. 初回登録済み構成を通常起動する時は SQLite/local、同じ DB、legacy root と兄弟ディレクトリ `<DataRoot>.v8`、両者から分離した `StandardLocal:BackupRoot`、`StandardLocal:VolumePins`、ホスト許可リスト、直接 HTTPS、適切な JWT 署名鍵、閉じた binding を確認する。通常自動バックアップ・他の限定 writer/maintenance プロファイルとの併用は拒否する。旧モードを無理にオンにする必要はない。
3. 既存の署名済み集合と停止ペアを再検証し、通常の利用者経路でファイル保存・署名付き追加を行う。追加作成と予約には明示の独立検証予算と確定済み所有者ピンが必要。署名登録・受信スロット作成・スロット変更・添付／取消は、既存の active binding を確認した通常 HTTPS 経路で利用できる。スロットの変更は本人が署名した次世代ポリシーと現世代・ダイジェストの一致を要求し、KEM 鍵・salt・導出バージョンは固定する。保持世代対応のサーバー API は有効添付を添付時の署名済み世代に保持し、旧世代での新規添付や取消済み再送を拒否する。追加 capability `X-CistaNAS-V8-Slot-Active-Edit: retained-v1` がある場合のみ使用中の編集 UI を提供し、旧 capability `unused-v1` は維持する。#497 の実通常 HTTPS 試験では未使用スロット変更→添付と3世代の独立復元を確認（CI 24/24）。スロット編集 UI はデスクトップ・Android・ブラウザで認証済み対応 capability がある場合に表示する。現世代の署名済み内容をレビューし、変更後の全所有者を別経路で再照合し、通信用署名パスワードで署名する。スロットパスワードを再設定しない。#500 の実 Chromium 通常起動・未使用スロット変更・同一 KEM／署名読み戻し・独立ファイル復元を確認した（ブラウザ54/54、CI24/24）。#502 の実 Windows と Chromium で編集・同一 KEM・独立署名検証と復元を確認（CI 24/24）。#505 の実 Windows と Chromium で使用中の編集・既存受信データの全 SHA・保持署名と鍵・独立復元を確認。使用中編集は既存添付を解除せず、利用中数を下回る上限を拒否する。#504 の分離 Android 未使用・使用中スロット編集試験コードは master に反映済み（統合 CI 24/24、両 APK ビルド）。[#524](https://github.com/actbit/CistaNAS/pull/524) の隔離ホスト Android 実エミュレーターで未使用・添付済みの両スロット編集、同一 KEM、署名付き読み戻し・ログアウト、通常 HTTPS の V7/V8 3世代独立復元と現在・保持ポリシー署名一致を確認しました（[実試験 1/1](https://github.com/actbit/CistaNAS/actions/runs/53289152103)、[統合 CI 24/24](https://github.com/actbit/CistaNAS/actions/runs/53289192713)）。画面収録は黒画像で外観は未確認、物理端末および PG/S3 の同等編集は別途です。各変更で DB の exact active claim をトランザクション内に束縛し、旧／V8 両保存先 marker を照合する。署名 ID・スロットは各4096、保持リンクは32768の検証上限を維持する。任意保管庫はこの標準 binding でも有効だが、各アカウントの明示同意が必要で既定オフ・手動解除を維持する。暗号文の形式、同意改訂、既存 active claim と両 marker を確認し、同意・暗号文レコードの上限は各4096とする。旧同意による書き込みは拒否し、無効化は暗号化済み内容を自動削除しない。標準の上限は無制限ではない。初回／変更の容量設定は [通常HTTPS書き込み](v8-normal-https-writer.ja.md) と [検証容量](v8-recoverable-capacity-headroom.ja.md) を参照。

#509 で .NET 10 Minimal API の HTTP リクエスト DTO 検証を有効化しました。宣言された必須項目・文字数・数値範囲等の違反は処理前に HTTP 400 を返します。新規資格情報・新パスワードは長さ制限を適用し、旧資格情報は従来の認証・認可・鍵復号経路で照合して既存データへのアクセスを維持します。V8 writer の許可・独立復元条件は変更していません。
#520 では通常認証と V3/V4 認証で、正しいパスワードを照合した後の失敗カウンターのリセットが永続化できない場合は、ログイントークンを発行せず拒否するようにしました。失敗カウンター更新の不成功は機密情報なしで記録します。SQLite と実 PostgreSQL 17.12 でロックアウト・security stamp の保持と新しい認証要求を確認（CI 24/24）。既存の認証・ボリューム鍵・writer 資格条件を緩和する変更ではありません。

4. 書き込み中・停止未確認・部分 claim・欠落オブジェクト・異なる識別子は拒否。正常停止で確定した世代の独立ペアを作成し、DB と暗号文・署名を検証して閉鎖する。

旧専用 SQLite プロファイルと標準 mixed binding は同一ではありません。[限定ローカルペア操作](v8-local-writer-pair.ja.md) の rebind を標準混在ペアの無条件復元開始に流用しないでください。

## PostgreSQL/S3 の運用

以下は必須条件です。

- 明示的な PostgreSQL ホスト・DB 接続、明示的な S3 バケットと空でない prefix。V7/V8 混在では両者のバケットを分ける。
- immutable create と `If-None-Match` / `If-Match` の実資格確認（互換 S3 の個別明示設定を含む）。
- 安定した導入 ID、完全な独立所有者 pin 集合、停止済み・ドレイン済み writer、直接 HTTPS、独立復元で検証済みの閉じた claim。
- 初回署名作成と独立空 DB への取得・準備後、明示的に `NormalPostgreSqlWriteServing` を有効化する。署名必須共存は [混在三面資格](v8-mixed-admission.ja.md) と [署名必須通常運用](v8-strict-signed-normal-writer.ja.md) に従う。
- 停止時に active のまま保持し、新しい独立 PG dump/restore と両オブジェクト領域の一致を確認して正確な WriterId/Revision を指定し close。古いバックアップ・停止未確認・部分 claim では閉鎖しない。
- 独立復元の内容検証と、別 DB・別 S3 バケット／prefix で通常稼働することは別の条件。現行 prepare は複製済み claim を拒否し、DB OID と保存先に束縛された claim をそのまま引き継げない。PG/S3 の明示的な安全な復旧再バインドは未実装。元・復元先の claim を消去して起動しない。実 PG17.12／SeaweedFS4.58 の #515 では、複製済み閉じた claim を持つ復元先の未準備通常起動と誤った local 読取専用モードが listener 起動前に拒否され、元／復元先の DB 論理 cut・両保存先・claim・保持 dump が不変であることを確認した（実試験 1/1、CI 24/24）。#517 の読取専用オフライン検証では、正確な旧閉鎖 Revision・論理 cut・全物理オブジェクト集合を確認し、未参照オブジェクトの余分な追加も拒否する（実試験 1/1、CI 24/24）。読取のみの DB／S3 権限による別実試験も 1/1 成功した。通常認証・配信や writer admission は開始しない。安全な別復元先での通常認証も追加検証対象。

[PG writer オペレーター](v8-postgresql-writer-operator.ja.md)、[停止ペア](v8-offline-postgresql-pair.md)、[バックアップと復元](backup-recovery-checks.ja.md) を参照してください。

## データ保全と検証

ファイル単位の世代・操作 ID と短い確定トランザクション、暗号化チャンクの不変保存を前提とする。旧世代の参照を壊さず、競合時に一方だけ確定させ、切断後は同じ操作 ID の結果を再確認する。全 SHA 照合は独立復元先で実施する。証明のない削除・履歴解放・上限超過の公開はしない。旧世代の追加履歴は明示的な保管方式と予算を要する。

マージ済みの実例（合成データ・隔離環境）：

- [#485](https://github.com/actbit/CistaNAS/pull/485) PostgreSQL/SeaweedFS 実 G2 転送中の停止未確認バックアップ拒否、DB・両ストア・claim 保全、G3 独立復元。
- [#486](https://github.com/actbit/CistaNAS/pull/486) SQLite/local 実 G2 ステージ後の別 Program 起動拒否、先行バックアップ保持、G1–G3 独立復元、CI 24/24。
- [#436](https://github.com/actbit/CistaNAS/pull/436) Windows Dokan/Linux FUSE 実マウント・世代と独立復元。全ての物理チャンク変更条件を一律に合格とはしない。
- [#484](https://github.com/actbit/CistaNAS/pull/484) Android の隔離実エミュレーターで合成 pinned viewer の実 keyguard、再生停止、解除後の手動再生、同一 PID とキャッシュ解放。通常の認証済み受信者動画ロックは別の試験。
- [#513](https://github.com/actbit/CistaNAS/pull/513) 準備済み PostgreSQL/SeaweedFS の通常 HTTPS・実 Chromium 受領テキストプレビュー100回の表示・終了（各回全文一致、プレビュー DOM と入力欄の値の消去、書き込み・ダウンロード・429 なし、リビジョン維持）。別途の明示ダウンロードと独立復元の全 SHA 一致、CI 24/24。画像・動画・全クライアントの100回試験およびメモリの完全消去の証明ではない。詳細は [受領プレビューと保存](v8-browser-received-preview-save.ja.md)。
- [#521](https://github.com/actbit/CistaNAS/pull/521) 実 PostgreSQL/SeaweedFS・実 Chromium 受領 PNG 写真50回とテキスト100回を、画素・全文一致、各回の DOM 消去、ループ中の書込み・ダウンロード・429 なし、リビジョン不変、写真の独立復元全 SHA 一致で確認（[統合 CI 24/24](https://github.com/actbit/CistaNAS/actions/runs/53280353249)、ブラウザ54/54）。実受領動画の反復や物理メモリ完全消去は別の検証。
- [#522](https://github.com/actbit/CistaNAS/pull/522) 専用 Linux FUSE 実マウントで未確定64 Bが開いているハンドルから見える状態を作り、明示 fsync・close なしで当該子プロセスを強制終了。同じマウントディレクトリを再利用し、旧確定9,437,221 Bの全 SHA と独立復元 SHA の一致を確認（[統合 CI 24/24](https://github.com/actbit/CistaNAS/actions/runs/53276421889)、該当カーネル群10/10）。全クライアント、PG/S3 上の FUSE 中断、任意の障害時点を包括するものではない。
- [#486 の Linux CI](https://github.com/actbit/CistaNAS/actions/runs/53123610877) の独立 SQLite V8 read-only pair で別 stock HTTPS プロセス、所有者・受信者の新規ログイン、署名・スロットと全 SHA 一致。物理別ホストおよび PG/S3 混在の復元先ログインを証明するものではない。

## 2027-01-02 追加実回帰（合成データ・隔離環境）

- [#524](https://github.com/actbit/CistaNAS/pull/524) StandardLocal 実 Android エミュレーターの未使用・添付済み受信スロット編集は1/1、同一 KEM、署名再読込、ログアウト、V7/V8 3世代の独立復元で全 SHA と現在／保持ポリシー一致。通常認証済み受領動画も実 keyguard で停止し解除後手動再生、同一 PID、全 SHA とキャッシュ解放を確認。統合 CI は Windows の初回 SQLite migration タイムアウト分を変更なしで再実行し24/24。画面外観・物理端末は未確認。
- [容量・DB・受領者検証7/7](https://github.com/actbit/CistaNAS/actions/runs/53290816968)（試験対象 `3b4eee2a071cfed9c83733c49d3bb35a3c8eae12`）: SQLite/local と PostgreSQL/SeaweedFS の容量残0/1 B の境界と1 B 超過拒否、通常 HTTPS SQLite の同条件、SQLite tmpfs 実 DB 枯渇、PG tablespace 実枯渇（SQLSTATE 53100）、S3 条件付き作成の衝突（412）、SQLite 管理クライアント2認証セッションと実 PG/S3 ブラウザ2認証セッションを確認。旧確定世代・DB/オブジェクト集合の保全と失敗時に確定 receipt を増やさないこと、障害解消後の同一操作確定、独立 G1/G2 と現行 G3 の全 SHA、片方のログアウト後も他方の再読込を確認。
- [Linux実ネイティブ3系統](https://github.com/actbit/CistaNAS/actions/runs/53285732271) と [Windows実ネイティブ2系統](https://github.com/actbit/CistaNAS/actions/runs/53285732302) でフォルダー作成・移動競合、別ボリューム同名ファイルの並行 G1/G2 の独立 SHA 一致、Linux で S3 遅延時の旧世代・バッファ保全を確認。別ボリューム移動の確認とは異なる。追加の [実Windows/Dokan](https://github.com/actbit/CistaNAS/actions/runs/53285715868) は強制終了後の同一ドライブ再マウントと独立 G3 SHA 一致を確認。
- [DB/S3 障害4/4](https://github.com/actbit/CistaNAS/actions/runs/53288677951)（同じ試験対象）: SQLite の確定前／後切断・読取専用・ロック・実ローカル容量枯渇、実 PG 読取専用と確定後応答喪失、実 S3 保存領域枯渇。旧世代・確定 receipt の維持、同一操作再試行、独立復元で全 SHA 一致を確認。これらは実際の障害を含む限定したケースで、別物理 DB/S3 への writer 再バインド、復旧機能、全リスク台帳の合格を意味しない。

- [PG/S3 容量競合](https://github.com/actbit/CistaNAS/actions/runs/53295597043)（R073/R082）では同名・別操作 ID の同時作成で片方のみ確定し、敗者は HTTP 409、本文取得・ステージ・admission・receipt なし。独立復元3ファイルの全 SHA 一致。
- [SQLite の順序外確定](https://github.com/actbit/CistaNAS/actions/runs/53298516855) と [PG/S3 の順序外確定](https://github.com/actbit/CistaNAS/actions/runs/53298511711)（R095/R310/R311）は順序の異なる受領を保持し、欠落 ordinal の確定を HTTP 409 で拒否（G1維持、ready/receipt なし、DB・オブジェクト集合不変）。欠落ステージを補って同一操作で確定、G1/G2 の独立 SHA と現行 G3 を確認。
- [#526](https://github.com/actbit/CistaNAS/pull/526) の実 [Linux FUSE](https://github.com/actbit/CistaNAS/actions/runs/53304962930) と [Windows Dokan](https://github.com/actbit/CistaNAS/actions/runs/53304962896)（R068/R069）は別認証・別実マウントから同じ G1 を変更し、片方の G2 確定、敗者 fsync I/O エラーと新しいマウントでの確定値を確認。各2,097,153 B の2ファイル、各3世代の独立 SHA・receipt が両 OS で一致し、敗者 admission なし。試験側で個別のモード選択を修正し、複数ログイン後は通常の60秒制限を維持して待機した。製品の制限・writer gate は変更していない（[統合 CI 24/24](https://github.com/actbit/CistaNAS/actions/runs/53304969056)）。
- [4GiB+1 B の実 Linux FUSE/PG/S3](https://github.com/actbit/CistaNAS/actions/runs/53295591263)（明示大容量、試験対象 `421849c4eae9eb3d1dacb1c0b4f6820e9d6e8623`）は4,294,967,297 Bの G1–G3 を実書込・再読込し、独立保持ペアから各世代の全 SHA 一致。実 native 試験約59分29秒、stock の全試験約90分。G1/G2/G3 の fsync は665.0/898.9/44.4秒、全量読取は334.4/462.7/761.4秒。データ保全を実証した限定条件で、性能目標の達成・既定上限の変更・64GiB実測・全プラットフォーム同等の証明ではない。
- 追加の [PG/S3 root 上限](https://github.com/actbit/CistaNAS/actions/runs/53308562109) と [SQLite 固定世代・再送](https://github.com/actbit/CistaNAS/actions/runs/53308568732)（`f859aa389`）では、64 root の独立復元と65件目の書込前拒否、旧 G1/G2 固定読取・同一 receipt・独立 SHA を確認。[S3 実容量枯渇](https://github.com/actbit/CistaNAS/actions/runs/53311772158) は初回・更新時とも旧確定状態を保全。初回試験は容量解放直後の G2 再送が HTTP 500 で失敗し、変更なしの再実行で同一暗号文再送と独立 G1/G2・現行 G3 SHA が一致した。容量回復後の即時再開・所要時間は未保証。
- [容量再送の診断追加 #529](https://github.com/actbit/CistaNAS/pull/529) は試験コードのみで、従来の即時再送・期待 HTTP 200 を変えない。[初回・更新容量試験](https://github.com/actbit/CistaNAS/actions/runs/53322470137) は3/3、容量解放後の両再送は HTTP 200。さらに [master `2b53b936` の DB/S3 4系統](https://github.com/actbit/CistaNAS/actions/runs/53329474144) は14/14 TRX 成功（SQLite 実切断前後・読取専用・書込ロック・実 ENOSPC、PG 読取専用・確定後応答喪失、S3 実 ENOSPC と実 GUI 試験）。確定前は旧 G1・receipt 未発行、確定済み応答喪失は同一 receipt、同一操作再送と独立復元 SHA 一致。S3 更新の解放直後再送も HTTP 200。ただし非200時の新診断は未実行、過去の再送失敗の原因および回復時間は未確定。writer gate・本番再送・復旧機能に変更なし。
- [96MiB の実 FUSE ページ試験](https://github.com/actbit/CistaNAS/actions/runs/53311776312) は100,663,296 B の G1–G3 の独立 SHA が一致し、fsync は13.708/15.130/1.720秒。G2 の1 B変更は95 GET（5.411秒）・96 stage（7.953秒）。4GiB+1 B では4096 GET（316.459秒）・4097 stage（516.210秒）・final（44.427秒）。現行 G1→G2 は署名済前世代の全量を送る scoped sequential bootstrap、差分 capability は G2 以降（target G3）。初回更新の高速化は署名付き系譜、exact receipt、保持された不変オブジェクト、独立復元の整合が必要な未実装課題。性能保証・writer gate 緩和ではない。

個別の回帰ケースに対する実試験は継続中です。個別合格や CI 成功だけではリリース合格や製品全体の完成を意味しません。

## 残る要件

- 全リスク台帳の部分確認を解消。異常系、実 UI、性能、独立復元を継続。
- 未準備環境から初期設定を完了する運用手順、標準 SQLite/local の任意保管庫と受信者管理の各実クライアント経路の評価。V8 の既定選択と書き込み許可は別に扱い、安全条件は維持する。
- PG/S3 の独立復元後の通常認証と安全な再稼働、標準起動の書き込み準備手順の統合。
- 既存 V8 所有者ボリュームのパスワード変更、すべてのクライアントでの認証済みプレビューや保管庫利用経路、Mac 実マウント（保留）。
- 秘密鍵・パスワード・JWT は平文永続化しない。任意のアカウント単位 E2EE 保管庫のみ暗号化保存、既定オフ、手動解除、ログイン用パスワードは対象外。

### 受信スロット保持世代と直前版からの導入（#499 の変更範囲）

使用中の受信スロットのポリシー編集は、従来の明示取消とは別操作であり、添付時の署名済み世代を保持するサーバー側経路を追加する。旧世代で新規添付は許可しない。署名済み既存添付の厳密一致の再送のみ読取専用で確認し、取消済みを復活させない。新しい世代の UI は #505 の実 Windows と Chromium で確認済み（CI 24/24）。Android は #524 の隔離実エミュレーターで未使用・添付済みの編集を確認済み（物理端末・画面外観は別）。直前版 SQLite/local および明示資格済み PG/S3 では完全な独立停止ペア・所有者 pin・同じ物理位置の旧閉鎖済み claim を要求する移行を追加する。未確認状態や別物理位置では書き込み再開を拒否する。明示的な同一 v2 intent の停止回復は、通常 writer と区別した保守 claim で旧／新の独立検証と marker の正しい順序を再確認する。旧版の実 SQLite/local では8境界、実 PostgreSQL 17.12 / SeaweedFS 4.58 では保守 DB 確定直後・最初の保守 marker・スキーマ変更直後・閉鎖 DB 確定直後・最初の閉鎖 marker の5境界で中断を検証（#510 は明示選択できる分離回帰試験、統合 CI 24/24）。通常起動・相違する intent を拒否し、同一 intent による回復、V7/V8 の独立復元と全 SHA 一致を確認した。SQLite G3、PG/S3 G4 の通常 HTTPS 書き込みを回復後に実証した（#499 CI 24/24）。保持元・旧 V7・V8 履歴を削除しない。[PG/S3 停止スキーマ移行](v8-postgresql-writer-operator.ja.md)。
