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
