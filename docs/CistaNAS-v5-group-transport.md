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

- v5の各グループに、`camellia-256-ccm`用の通信鍵と`GroupKeyEpoch`を持たせる。
- 現在のグループメンバーだけが、TLSで現在の鍵を取得できる。
- グループメンバーの追加・削除・ユーザー削除によって、v5通信鍵を新しい乱数鍵へローテーションする。
- wire envelopeの認証コンテキストにはグループ名、ボリュームID、ファイルID、チャンク番号、revision、E2EE鍵世代、グループ鍵世代を含める。
- 古いグループ鍵で作られたv5 envelopeは、ローテーション後のAPIでは認証に失敗する。
- サーバー側の通信鍵レコード自体はASP.NET Data Protectionで保護して保存する。

グループ変更によって「これからのクライアント–サーバー通信」は切り替わるが、旧メンバーがすでに取得したE2EEチャンクやE2EE鍵を後から消すことはできない。過去データまで旧メンバーから読めなくする必要がある場合は、別途E2EE鍵の再生成・チャンク再暗号化・旧鍵の失効が必要になる。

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

Windows の名前変更は、開いた時点の ID と移動元の ID が同じ場合に限る。フォルダ作成では初期の版番号 `0` も照合する。古いクライアントが版番号を省略した場合には照合されない。

ブラウザ版とモバイル版も、v5 アップロードの確定前にルート直下のファイル名とフォルダ名を復号し、大文字と小文字を区別せず照合する。名前を確認できない場合やカタログの版が変わった場合は保存を中止する。暗号化された名前の重複はクライアント側で判定するため、全クライアントを更新する必要がある。

同名の項目が登録済みの場合、マウント時に重複分をファイルは `conflict-…`、フォルダは `conflict-dir-…` という別名で表示する。子項目は親の ID に従って表示する。保存済みの暗号化ファイル名や本体は変更しない。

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
