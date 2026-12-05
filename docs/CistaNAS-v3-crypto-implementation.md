# CistaNAS v3 暗号化・鍵管理 実装ノート

仕様書の版番号を v3 に統一した実装記録。v3 は新規ボリューム専用であり、旧形式の読み書き・移行・暗号互換処理は実装しない。

## 実装状態

| Phase | 実装内容 | 状態 |
| --- | --- | --- |
| 1 | Argon2id、用途別 HKDF-SHA512、ログインと暗号解錠の分離、パスワード変更 | 完了 |
| 2 | ServerUserSecret、サーバー側解錠、クライアント／サーバー二重暗号化、セッション管理 | 完了 |
| 3 | Identity Key、sntrup761 + FrodoKEM-1344-SHAKE の複合 KEM、共有追加／解除、鍵ローテーション | 実装完了・機能フラグ待ち |
| 4 | 既知解・改ざん・Nonce・鍵分離・KEM・二重暗号化のテスト、ビルド検証、障害時の原子更新 | 実装完了・外部レビュー待ち |

## 暗号スイート

- Password KDF: Argon2id v1.3
- 用途別鍵導出: HKDF-SHA512
- クライアント側: ChaCha20-Poly1305
- サーバー側: Camellia-256-CCM
- 共有鍵配送候補: sntrup761 + FrodoKEM-1344-SHAKE
- 通信: TLS 1.3
- 鍵: 32 bytes、Nonce: 12 bytes、タグ: 16 bytes
- 標準チャンク: 1 MiB

Camellia-CCM と複合 KEM は、`V3Options` の検証フラグが両方有効になるまで使用しない。未検証方式への自動フォールバックはない。既定では v3 自体が無効である。

## 実装位置

- 共通暗号・鍵管理: `CistaNAS.Shared/Crypto/V3/`
- Web の永続化・解錠・API: `CistaNAS.Web/Crypto/V3/`
- API Client: `CistaNAS.Api.Client/Api/CistaNasApiClient.V3.cs`
- v3 API: `/api/v1/v3`
- v3 の暗号テスト: `CistaNAS.Tests/V3CryptoTests.cs`

主な保護は次の通り。

1. パスワードから PasswordRoot を生成し、AuthenticationKey、ClientUnlockKey、ServerUnlockKey をドメイン分離して導出する。
2. E2EE の E2eeVolumeKey とサーバー側の ServerVolumeKey は独立した CSPRNG で生成する。
3. クライアントは ChaCha20-Poly1305 で内側暗号化し、サーバーは Camellia-CCM で外側暗号化する。
4. クライアントは内側だけ、サーバーは外側だけを復号する。
5. 各鍵ラップ、チャンク、世代、ファイル、ユーザー、ボリュームのコンテキストを AAD に結合する。

## データ欠損防止のコミット手順

v3 のチャンク更新は、既存オブジェクトを直接上書きしない。書き込みごとに
`{FileId}/v3/{GUID}` の新しい不変オブジェクトを作成し、保存後に同じオブジェクトを再読込して
SHA-256 を検証する。検証に成功した後でだけ、`FileCryptoRecord` のチャンクマニフェストを
`WriteAtomicAsync` で置換する。

この順序により、書き込み途中のプロセス終了、保存後応答の消失、マニフェスト更新失敗が起きても、
旧マニフェストと旧チャンクは現行データとして残る。未コミットの新オブジェクトは読み出し対象に
ならず、欠損チャンクをゼロ埋めや部分データとして返さない。途中更新で残った孤立オブジェクトは、
現行マニフェストを参照して安全性を確認できるガベージコレクタの対象とするまで削除しない。

この仕組みは論理的な途中書き込み・メタデータ不整合を防ぐものであり、ディスク故障、誤削除、
ストレージ事業者障害による物理的消失を単独では防がない。運用時はストレージ側の冗長化、
スナップショット、バックアップ、復旧テストを別途必須とする。

## 共有モード

Shared モードでは Identity Key の登録と公開鍵の取得を行い、共有追加時に複合 KEM の暗号文を生成する。共有鍵の結合は、方式識別子・受信者・公開鍵・KEM 暗号文・ボリューム・世代を含めた HKDF ベースの combiner を使用し、単純な XOR は使用しない。

Shared モードの追加は複合 KEM ラップを必須とし、通常のパスワードラップへの自動ダウングレードはない。共有解除後に既存ファイルの E2EE 鍵を安全に再暗号化できない場合、更新を拒否する安全側の動作とする。

## 永続化とセッション

- 平文の ClientUnlockKey、ServerUnlockKey、E2eeVolumeKey、ServerVolumeKey は永続保存しない。
- ServerUserSecret は ASP.NET Data Protection で保護して保存する。
- セッション解錠鍵はメモリ上で期限管理し、ログアウト、期限切れ、ユーザー削除、共有解除、強制ロック、世代変更時に破棄する。
- 実運用では Data Protection のキーチェーンを永続化・バックアップしなければ、再起動後に ServerUserSecret を復元できない。
- 管理者によるパスワードリセットは、暗号鍵の解錠を保証しない。

## 検証済み範囲

以下を自動テストで確認している。

- Argon2id と HKDF の決定性・用途分離
- 認証 verifier が生の AuthenticationKey を保存しないこと
- E2EE／サーバー鍵ラップと AAD 改ざん検出
- 二重暗号化の正常復号、ランダム Nonce、タグ改ざん検出
- 保存チャンクの欠損、外側暗号文の途中切断、内外タグ改ざん、不正な PayloadLength の fail-closed 検出
- 保存先の途中書き込み失敗時に、直前のコミット済みチャンクを保持する原子書き込み
- 無効な暗号スイートでの拒否とフォールバック禁止
- 複合 KEM の combiner とコンテキスト不一致の拒否
- Identity Key の秘密鍵保護と共有ボリューム鍵の復元
- Shared 追加、鍵世代、ファイル鍵の再暗号化要求に関するサービス側検証

## 残る有効化条件と限界

本実装は外部暗号レビュー済みではない。特に Camellia-CCM の実装・性能・容量上限、複合 KEM の安全性、Windows／Android／WASM の実機相互運用、クラッシュ時の秘密情報露出について、外部レビューと実機試験が完了するまで本番で有効化してはならない。

また、悪意のあるサーバー、完全なクライアント侵害、パスワードの特定、既に取得された平文・旧暗号文・DEK、解錠中にサーバーが保存した ServerUnlockKey は、この構成だけでは回収・防御できない。Web クライアントは配信元が侵害された場合に秘密情報を窃取され得る。

`CistaNasOptions:V3:Enabled`、`CamelliaCcmValidated`、`HybridKemValidated` は、レビュー完了後に明示的に有効化する。
