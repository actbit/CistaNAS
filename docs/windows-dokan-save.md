# Windows Dokan の置き換え保存

通常ボリュームで、同じボリューム内の一時ファイルを既存の名前に
**一度の上書き rename**（例: Windows の `MoveFileExW` に
`MOVEFILE_REPLACE_EXISTING` を指定）で切り替えられます。対応する
CistaNAS サーバーと Windows クライアントの組み合わせが必要です。

新しい内容を書き終えたあと、サーバーはファイル一覧の参照を一度だけ
切り替えます。元ファイルを先に削除したり、クライアントへダウンロード
し直したりしません。切り替え前の失敗では元の名前に旧版が残り、
切り替え後は同じ名前に新版が残ります。確定後に応答だけ失われた場合は、
開き直して保存結果を確認してください。

- Windows の `ReplaceFileW` が使う自動一時バックアップ付き保存は、
  一つの rename ではなく複数の操作です。標準の自動退避名への最初の移動は
  拒否し、元ファイルを保護します。この保存方式を要求するアプリは
  Dokan 上への直接保存に対応しない場合があります。
- アプリによる明示的な別名バックアップや、既存ファイルへの複数回の
  分割書き込みは、一操作にまとめられません。
- フォルダ、別ボリューム、E2EE マウントへの変更ではありません。
- 操作成功後も旧版を取り出せる履歴・バックアップ機能ではありません。

## 末尾がピリオドまたは空白の名前

Windows の通常のパス処理では、ファイル名末尾のピリオドや空白が Dokan に届く前に
取り除かれることがあります。通常ボリュームで `report.txt`、`report.txt.`、
`report.txt ` が別々に存在する場合、エクスプローラーなどでは後の2つを指定しても
`report.txt` が開く可能性があります。一覧に3つ表示されることは、安全に操作できる
という意味ではありません。

このような名前は **マウント経由で編集・改名・削除しないでください**。名前をそのまま
扱えるマウント外のクライアントまたは API で対象を確認し、末尾のピリオド・空白がなく、
同じフォルダーで重複しない名前に変更してからマウントで使ってください。
CistaNAS は既存ファイルを自動で改名しません。

### Trailing periods or spaces

Ordinary Windows paths can remove trailing periods and spaces before Dokan
receives the path. If `report.txt`, `report.txt.`, and `report.txt ` coexist,
Explorer may show all three but open `report.txt` for any of them. Do not
edit, rename, or delete such entries through the mount. Use a mount-free
client or API that preserves the exact name, verify the target there, and
rename it to a distinct name without a trailing period or space before
using the mount. CistaNAS does not rename existing entries automatically.
