# CistaNAS v5: グループ認可付きクライアント–サーバー暗号

## 目的

v5では、Camellia-256-CCMを「サーバーがS3へ保存する暗号」ではなく、クライアント–サーバー間のグループ通信ラッパーとして使う。
ファイル本文は従来どおりクライアント側でE2EE化し、サーバーはCamelliaを外したE2EEチャンクをそのままチャンクストアへ渡す。
したがって、S3に置かれるv5チャンクのバイト列は、v5の通信ラッパーを使わないE2EEチャンクと同一である。

```mermaid
flowchart LR
    client["クライアント<br/>内側E2EEチャンク"]
    envelope["v5 transport envelope<br/>Camellia-256-CCM + TLS"]
    server["サーバー<br/>Camelliaを検証・除去"]
    store[("S3 / チャンクストア<br/>内側E2EEチャンクのみ")]

    client -->|アップロード| envelope
    envelope -->|TLS| server
    server -->|Camelliaを除去| store

    store -. ダウンロード .-> server
    server -. 現在のグループ鍵で再ラップ .-> envelope
    envelope -. TLS .-> client
```

ダウンロードは逆順になる。サーバーはS3からE2EEチャンクを読み、現在のグループ通信鍵でラップして返す。サーバーはE2EEのファイル平文やファイル鍵を復号しない。

## グループ認可と鍵世代

- v5の各グループに、`camellia-256-ccm-hkdf-sha256-v1` 用の通信鍵と`GroupKeyEpoch`を持たせる。
- 現在のグループメンバーだけが、TLSで現在の鍵を取得できる。
- グループメンバーの追加・削除・ユーザー削除によって、v5通信鍵を新しい乱数鍵へローテーションする。
- wire envelopeの認証コンテキストにはグループ名、ボリュームID、ファイルID、チャンク番号、revision、E2EE鍵世代、グループ鍵世代を含める。
- 古いグループ鍵で作られたv5 envelopeは、ローテーション後のAPIでは認証に失敗する。
- サーバー側の通信鍵レコード自体はASP.NET Data Protectionで保護して保存する。

グループ変更によって「これからのクライアント–サーバー通信」は切り替わるが、旧メンバーがすでに取得したE2EEチャンクやE2EE鍵を後から消すことはできない。過去データまで旧メンバーから読めなくする必要がある場合は、別途E2EE鍵の再生成・チャンク再暗号化・旧鍵の失効が必要になる。

## 脅威モデル

| 層 | 保護するもの | 限界 |
|---|---|---|
| TLS | サーバーの認証、認証情報、鍵配布、メタデータと本文の通信 | TLS 終端ではこれらを参照できる。証明書を検証し、信頼できる経路で鍵を配る。 |
| v5 通信暗号 | TLS 終端後も通信鍵を持たない中継者によるチャンクの読み取り、改変、別の位置や転送方向への差し替えを防ぐ。 | 通信鍵は共有する。個人の署名にはならない。ユーザー認証、所属判定、リース、版照合を別途行う。 |
| E2EE | クライアントでファイル本文と名前を暗号化し、保存先とサーバーに平文を渡さない。 | サイズ、操作時刻、アクセスの関係は隠せない。削除、古い状態への巻き戻し、サービス停止も防げない。 |

ある世代の通信鍵が漏れると、その世代の両方向の記録から E2EE チャンクの取得や通信タグの偽造が可能になる。通信鍵だけでは E2EE の復号やユーザーのログインはできない。TLS 終端が鍵配布まで観測できる場合も同じ制約がある。サーバー侵害時は通信鍵や認可判定を信頼できない。クライアント鍵が独立に保護されていれば既存の暗号文には E2EE が残るが、侵害されたサーバーが配布するブラウザコードや公開鍵情報を使うとクライアント鍵も危険にさらされる。

## 方向分離と通信鍵の寿命

[HKDF-SHA-256](https://www.rfc-editor.org/rfc/rfc5869) の入力鍵をグループ通信鍵、salt を `CistaNAS/v5/transport-key/v1` とする。info はプロトコル識別子、暗号方式、グループ、ボリューム、ファイル、位置、版、鍵世代、長さを含む正規化済み AAD と末尾の方向バイト（送信 1、受信 2）から作る。サーバーが期待する方向を決める。旧開発版の通信形式とは互換性がない。

[CCM の長さ制約](https://www.rfc-editor.org/rfc/rfc3610) に従い、乱数 nonce は 16 MiB 未満で 12 バイト、以上で 11 バイトとする。同じ派生鍵で独立一様な乱数を q 回生成したとき、衝突確率の上界は q(q−1)/2^(8n+1)（n はバイト数）。q が 2^16 回なら 12 バイトで 2^-65 未満、11 バイトで 2^-57 未満となる。この計算は乱数生成器の故障や鍵ストアの巻き戻しを想定していない。

サーバーは両方向の合計で 65,536 回、64 GiB、24 時間を上限とし、次の最大サイズの転送に必要な余裕がなくなる前、または期限後の最初の鍵取得・転送予約時に更新する。送信側はワイヤ長、受信側は内側チャンク長を計上する。グループロック下で予約を永続化し、失敗時も消費分を戻さない。これはサーバー側で扱う転送の制限であり、配布先がオフラインで鍵を使用する回数は制御できない。鍵の更新時は現在の所属を再確認し、新しい鍵で再送する。保存結果が不明なときは先にファイル ID と版を確認する。

## 変更時の整合性

所属変更と通信鍵の配布は同じグループ単位の排他ロックを使用する。鍵の保存に失敗すると、所属変更は確定しない。鍵更新の後にDB保存が失敗すると、所属は変わらず鍵だけが更新される。転送中のクライアントは現在の鍵を再取得してから再試行する。

専用ボリュームが残る場合、グループの削除と同名グループの作成を拒否する。グループ削除でデータを自動削除しない。

```mermaid
sequenceDiagram
    participant C as クライアント
    participant S as API
    participant K as 通信鍵ストア
    participant D as 所属DB
    S->>K: グループのロック取得
    S->>K: 初期化済み通信鍵の世代を更新
    alt 鍵保存成功または未初期化
        S->>D: 所属変更を確定
    else 鍵保存失敗
        S-->>S: 所属変更を中止
    end
    S->>K: ロック解放
    C->>S: 通信鍵の取得
    S->>D: 同じロック下で所属を再確認
    S-->>C: 所属とE2EE鍵の両方を確認できた場合のみ配布
```

差分更新では、未確定チャンクをリースのハッシュに関連付ける。通常のハッシュ取得は確定済みの版を返す。書き手が `X-CistaNAS-Write-Lease` を付けると、自身の未確定版も参照できる。別のリースから前回の変更を確定できない。PUT 時にはサーバーがカタログのロック下で次の revision を検証する。上書き時に常に 0 を送っていた開発版クライアントは更新が必要になる。

グループ名は UTF-16 の64コード単位まで許可する。通信上の長さは UTF-8 のバイト数で表す。内側の暗号文が16 MiB未満なら従来と同じ12バイト、以上なら11バイトのnonceを使う。長さの決定には塩やタグを含む内側の暗号文の長さを使う。S3上の既存チャンクは変換しない。

### マウント時の保存と削除

共通ファイルシステムは新規ファイルの確定前に最新の一覧を復号し、同名の項目がないことと親フォルダの ID を確認する。ファイル削除時は書き込みリース取得後にもパスと ID を照合する。Windows では Dokan の Cleanup 時点で削除要求が残っている場合に限り削除する。

新規保存の確定では JSON、ファイル削除ではクエリに `expectedRevision` を指定する。サーバはカタログのロック中に版を照合し、不一致なら HTTP 409 を返す。この照合には更新済みのサーバとクライアントの両方が必要になる。確定応答が途切れた場合は同じ ID の保存結果を確認し、結果が不明な間は同じハンドルで別の ID を作成しない。

Windows の名前変更は、開いた時点の ID と移動元の ID が同じ場合に限る。フォルダ作成では初期の版番号 `0` も照合する。v5 では版番号を省略した場合や負数なら HTTP 400 を返す。通常の v1 ボリュームでは従来の省略を許可する。

ブラウザ版とモバイル版も、v5 アップロードの確定前にルート直下のファイル名とフォルダ名を復号し、大文字と小文字を区別せず照合する。名前を確認できない場合やカタログの版が変わった場合は保存を中止する。暗号化された名前の重複はクライアント側で判定するため、全クライアントを更新する必要がある。

同名の項目が登録済みの場合、マウント時に重複分をファイルは `conflict-…`、フォルダは `conflict-dir-…` という別名で表示する。子項目は親の ID に従って表示する。保存済みの暗号化ファイル名や本体は変更しない。

## 競合、負荷、復旧

- v5 の新規作成は `stagedUpload: true` で非公開にする。確定、移動、置換、フォルダ作成、ファイル鍵の再ラップは JSON、ファイル・フォルダ削除と修復はクエリに `expectedRevision` を含める。チャンク単位の revision はカタログ全体の版と独立している。
- グループ変更とデータ変更ではグループロックを先に取得し、その内側でリースやカタログを操作する。複数グループは名前の昇順。ダウンロードではストレージ読み取りと暗号処理の間はグループロックを解放し、ファイル読み取りロックの解放後に所属・ボリューム・世代を再確認する。すでに送出したデータは回収できない。
- `CistaNAS.V5` メーターの `group.lock.wait` と `group.lock.held` はミリ秒。サーバー側の同時転送数は `V5:MaxConcurrentTransfers`（既定 2）、ユーザーごとの上限はその値から 1 を引いた数（最低 1）。ユーザー上限超過時または `TransferWaitSeconds`（既定 5 秒）以内に枠を確保できない場合は HTTP 429 を返す。取得後は本文の読み書きを含めて `TransferTimeoutSeconds`（既定 120 秒）でキャンセルし、応答開始前は HTTP 503、開始後は接続を中止する。クライアントは同時 2 件、応答は 66 MiB + 4096 バイトまで。メモリ使用量には暗号処理の出力、ストレージ SDK、HTTP の内部バッファも含まれる。
- 負荷測定は `dotnet test CistaNAS.Tests -c Release --filter FullyQualifiedName~V5TransferBenchmark --logger "console;verbosity=detailed"` で単独実行する。CPU 時間、割り当て量とピーク常駐量はテストプロセス全体の値。
- バックアップ時は書き込みと所属変更を止め、DB、ヘッダー、カタログ、チャンク、`v5/groups/`、Data Protection 鍵リングとその復号に必要な証明書・設定を同一時点で保全する。鍵リングとデータの保管権限は分離する。
- カタログや鍵リングだけを旧状態へ戻さない。旧クライアントへの切り戻しでは v5 専用ボリュームにアクセスできない。旧サーバーでは v5 の認可境界を維持できないため、グループを外部公開したままダウングレードしない。切り戻しが必要な場合は書き込みを止め、対応するサーバー、クライアント、バックアップ一式を隔離環境で検証する。

### 鍵更新時の再試行と競合

チャンクの GET と PUT でクライアントは `X-CistaNAS-V5-Group-Key-Epoch` を送る。書き込み前の世代不一致（HTTP 409、`code: v5_transport_epoch_changed`）に限り、所属確認を伴う鍵取得をやり直し、世代が変われば 1 回だけ再試行する。タグ検証失敗、所属喪失、通常の版競合、通信切断では自動再送しない。

PUT の再試行前にリース付きで保存状態を調べる。同じ版・同じ SHA-256 なら完了扱いとし、未保存の初版または直前の版だけ送信を許す。カタログ操作には対象を確認した時点の版を渡す。最新版での自動上書きはしない。未確定データの破棄には `DELETE /api/v5/groups/{groupName}/files/{fileId}/pending` を使い、所属、対象 ID、リース、未確定状態を検証する。

### 鍵の使用量とストレージ負荷

各ノードは共有グループロック内で毎回鍵レコードを読み、最大 16 回分と転送長の 16 倍（最低 1 MiB、残量で制限）を先に永続化する。未使用枠は同一世代・同一鍵でのみ有効とし、再起動時は破棄する。複数ノードでの運用には全ノードに有効な排他制御、同じ鍵リングと一貫したストレージが必要。これらを検証するまでは単一ノードで運用する。

`CistaNAS.V5` の `transport.key.reads`、`transport.key.writes`、`transport.key.reservations`、`transport.key.write` で読み書き、予約件数、書き込み時間を測る。実 S3 では SDK の再試行やロック取得も含むリクエスト数と転送レイテンシを別途測定する。

### バックアップからの復元

1. 全ノードを停止する。復元ごとに新しい GUID を発行し、バックアップ外の設定 `CistaNas__V5__RestoreId` に全ノードで同じ値を設定する。設定とデータを一緒に巻き戻すと、サーバー単独では復元を検知できない。
2. 同一時点のデータと鍵リングを復元し、所属、E2EE 鍵の配布先、通信鍵レコードの一覧を照合する。
3. 本番と同じストレージ・鍵リング設定で 1 台から `dotnet CistaNAS.Web.dll --v5-restore-keys=true` を実行する。HTTP を公開せず、保護された復元状態を pending にしてから各鍵を更新する。途中失敗時は公開せず、原因を解消して再実行する。
4. 終了コード 0 と監査ログ `V5Restore` の復元 ID、グループのハッシュ、完了件数を確認してログを外部保管する。復元 ID は設定したまま全ノードを起動する。完了記録と ID が一致しなければ v5 有効時の起動を拒否する。

## API

`/api/v5` は既存の認証を使用する。通信鍵、鍵情報、チャンク、ハッシュの転送には IP ごとの専用レート制限を適用し、管理操作には従来の API 制限を適用する。v1 APIとは独立したバージョン空間を持つ。
グループE2EEボリュームの管理面とデータ面は、どちらもこのv5名前空間を通る。

### グループ・ボリューム管理

- `GET /api/v5/group-volumes`
- `POST/GET/DELETE /api/v5/groups/{groupName}/volume`
- `POST /api/v5/groups/{groupName}/volume/lock`
- `GET /api/v5/groups/{groupName}/transport-key`
- `GET /api/v5/groups/{groupName}/e2ee-key`
- `GET /api/v5/groups/{groupName}/group-key-info`
- `GET /api/v5/groups/{groupName}/group-members`
- `GET /api/v5/groups/{groupName}/member-public-keys`
- `POST /api/v5/groups/{groupName}/add-wrapped-key`
- `POST /api/v5/groups/{groupName}/add-wrapped-keys-batch`
- `PUT /api/v5/groups/{groupName}/quota/{username}`
- `POST /api/v5/groups/{groupName}/revoke`（内側の KeyEpoch が 0 の場合）
- `POST /api/v5/groups/{groupName}/rotate-group-key`
- `POST /api/v5/groups/{groupName}/rewrap-file-keys`
- `GET /api/v5/groups/{groupName}/integrity`
- `POST /api/v5/groups/{groupName}/repair/{fileId}`
- `POST /api/v5/groups/{groupName}/gc`
- `GET /api/v5/groups/{groupName}/stats`

### ファイル・チャンクデータ

- `POST /api/v5/groups/{groupName}/mount`
- `POST/GET /api/v5/groups/{groupName}/files`
- `GET /api/v5/groups/{groupName}/entries`
- `POST /api/v5/groups/{groupName}/directories`
- `DELETE /api/v5/groups/{groupName}/directories/{directoryId}`
- `POST /api/v5/groups/{groupName}/move`
- `POST /api/v5/groups/{groupName}/replace/{targetId}`（移動元・移動先の書き込み中は拒否し、同じカタログ更新でファイルを置換する。旧サーバーでは置換を中止する）
- `POST /api/v5/groups/{groupName}/files/{fileId}/write-lease`
- `POST /api/v5/groups/{groupName}/files/{fileId}/write-lease/renew`
- `DELETE /api/v5/groups/{groupName}/files/{fileId}/write-lease`
- `GET /api/v5/groups/{groupName}/files/{fileId}/chunk-hash/{chunkIndex}`
- `PUT/GET /api/v5/groups/{groupName}/files/{fileId}/chunks/{chunkIndex}`
- `PATCH /api/v5/groups/{groupName}/files/{fileId}/finalize`
- `DELETE /api/v5/groups/{groupName}/files/{fileId}`

チャンクPUTの本文はv5 transport envelopeであり、サーバーは復号後のE2EE本文だけを既存の`E2eeFileService`へ渡す。クライアント側では`CistaNasApiClientV5`のラッパーを使える。

グループE2EEボリュームは `group__{groupName}` という予約名と v5 transport protocol を持つ。
このボリュームのデータ面は v5 専用であり、旧 `/api/v1/e2ee` の mount・wrapped-key・
file/chunk 操作、通常の `/api/v1/files`、通常の mount、ストリーミングトークンからは利用できない。
旧 `/api/v1/e2ee/create-group-volume` は移行案内の `410 Gone` を返し、旧 v1 の
ボリューム単位の管理操作（一覧・lock/delete・grant/revoke を含む）も v5 ボリュームには
適用できない。管理者権限による旧APIの迂回も許可しない。
旧ヘッダでも `group__` プレフィックスを v5 専用として扱うため、既存の保存データを移行せずに
旧 API への迂回を閉じる。v5 のグループメンバーシップと、そのユーザー宛ての inner E2EE wrapped key
の両方が必要である。

`/api/v1/groups` のグループ作成・メンバー変更は、v5ボリュームのデータAPIではないため残る。
メンバー追加・削除・ユーザー削除時には、サーバー側でv5通信鍵をローテーションする。

## 互換性

通常ボリュームのv1実装と、v3/v4のAPI・暗号形式・保存済みオブジェクトは変更しない。
v5を有効化しても、既存v3/v4のデータをv5へ自動変換しない。v5のグループ通信鍵を
削除・再作成する場合も、S3上のE2EEチャンクは変更されない。

設定は次のとおり。

```json
{
  "CistaNas": {
    "V5": {
      "Enabled": true,
      "CamelliaCcmValidated": true,
      "SecretProtectorPurpose": "CistaNAS/v5/group-transport-key"
    }
  }
}
```
