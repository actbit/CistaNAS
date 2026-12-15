# Volume master keys / ボリュームのマスターキー

A new encrypted volume samples a fresh master key from a cryptographically
secure random number generator. It is not derived from the account or volume
password. The password KDF derives a separate key-encryption key (KEK), which
wraps the random master key for later unlocking. Reusing a password does not
reuse a master key.

Server-encrypted volumes generate their key on the server. Personal E2EE and
V7 group volume creation generate the owner's master key on the client:
native apps use .NET's cryptographic RNG and the web client uses Web Crypto.
V7 group epoch keys are separate from the owner's master key. This change
does not regenerate existing keys or change the volume format.

Changing your account login password does not change the password that opens an existing personal E2EE volume or re-wrap its key on the server. Keep the original volume password, even if it used to match your login password.

新しい暗号化ボリュームのマスターキーは、暗号学的に安全な乱数生成器から
ボリュームごとに新しく生成します。ログインやボリュームのパスワードをもとに
マスターキーを生成することはありません。パスワードから導出するのは、
マスターキーを保護して後から解除するための別の鍵（KEK）です。同じパスワードを
使ってもマスターキーは共有されません。

サーバー暗号化ではサーバーで、個人E2EEとV7グループのオーナー鍵はクライアントで
生成します。V7のグループ鍵（エポック鍵）はオーナーのマスターキーとは別の鍵です。
既存ボリュームの鍵や形式は変更しません。

ログインパスワードを変更しても、既存の個人E2EEボリュームを開くパスワードは変わらず、
サーバーはその鍵を再ラップしません。以前はログインと同じパスワードだった場合も、
引き続き元のボリュームパスワードで開いてください。
