# CistaNAS v6 hybrid KEM transport

v5 の通信ラッパーは互換性のため変更せず、v6 を別プロトコルとして追加する。

v6 の `POST /api/v6/groups/{groupName}/transport-key` は、クライアントが送った
ハイブリッド公開鍵を使って `sntrup761` と `FrodoKEM-1344-SHAKE` の両方を
カプセル化する。2つの共有秘密は長さ付きで HKDF-SHA-512 に入力し、その結果から
AES-256-GCM の一時ラップ鍵を導出する。サーバー側のグループ通信鍵はこのラップ鍵で
暗号化され、応答には生の通信鍵を含めない。

実装上の識別子は `sntrup761+frodokem-1344-shake-hkdf-sha512-v1`、通信ラッパーは
v5 と同じ Camellia-256-CCM だが、ワイヤ形式・コンテキスト・保存領域は v6 として
分離される。v5 のクライアントは v6 のボリュームへ接続できず、v6 のクライアントも
v5 のボリュームを誤って扱わない。

デスクトップ／モバイル向けには `CistaNasApiClientV6.GetV6GroupTransportKeyAsync` と
`UploadV6ChunkAsync` / `DownloadV6ChunkAsync` を利用する。v6 ボリュームの作成には
`CreateV6GroupVolumeAsync` を利用する。

## 読み取り整合性とメモリ

v6 のチャンク読み取りでも、読み取り開始時に取得した `ContentGeneration` を
`X-CistaNAS-V6-Content-Generation` で各チャンク要求へ伝播する。ファイルの確定内容が
途中で置換・縮小・拡張された場合、サーバーは `409 v6_read_integrity_changed` を返し、
クライアントは古い世代と新しい世代のチャンクを混在させない。Dokan、モバイル、WASM の
プレビューはこの世代固定を利用し、認証に失敗した結果や不完全な結果を成功扱いにしない。

復号済み平文は必要なチャンクだけを RAM 上で処理する。v6 も平文の一時ファイル、永続的な
平文キャッシュ、メモリ不足時の平文ディスク退避を作成せず、不要になった暗号バッファと
平文バッファをゼロクリアする。サーバーとクライアントの転送枠は件数だけでなく容量を
考慮し、サーバー既定値は `V6:MaxTransferMemoryMiB=512`（最小 256 MiB）である。
66 MiB チャンクを2並列で扱う場合は、HTTP・ストレージSDK・OSの余裕を含めて1 GiB以上の
RAMを推奨する。OSのスワップ、休止状態、クラッシュダンプ、外部アプリのキャッシュは
CistaNASから完全には制御できないため、必要に応じて暗号化または無効化する。
