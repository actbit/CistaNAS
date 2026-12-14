# Windows クライアントのアプリ内閲覧

Windows アプリのボリューム一覧で **アプリ内で閲覧** を選びます。暗号化ボリュームは通常どおり解錠してください。Windows のドライブ文字や Dokan のマウントは不要です。本機能は読み取り専用で、サーバーのアクセス権を変えません。

| 種類 | 初期対応 |
| --- | --- |
| 写真・画像 | JPEG、PNG、WebP、GIF、BMP、ICO、AVIF。実際のデコード可否は内蔵画像エンジンに依存し、アニメーションは静止画として表示 |
| 動画 | MP4、MOV、MKV、WebM、AVI、WMV、MPEG、MPEG-TS、3GP、OGV、FLV など。再生可否はファイル内のコーデックにも依存 |
| PDF | ページ送り表示。パスワード付き PDF、フォーム編集、電子署名の検証は対象外 |
| テキスト | 既存の TXT、Markdown、JSON、CSV、XML、YAML、ログ等 |

写真と PDF はファイルが 32 MiB 以下の場合に表示します。画像と PDF ページは表示時に縮小します。動画は必要な範囲だけ取得し、再生・一時停止と前後 10 秒の移動に対応します。外部再生アプリに渡すことや、復号済みのファイルを一時ファイルとして作ることはありません。

E2EE ファイルはサーバーから暗号化されたチャンクを取得し、アプリ内で復号します。閲覧を閉じるかログアウトすると、転送を止めて閲覧用の鍵・バッファを解放します。動画には LibVLC、PDF のページ描画には PDFtoImage/PDFium を使用しています。

## 動画の回帰テスト

Windows CI は、FFmpeg のテストパターンから作成した H.264/MP4 と VP9/WebM を、製品と同じ範囲読み取りストリーム経由で LibVLC に渡し、デコードされたフレームが出力されることを確認します。画面の実操作ではなく、メモリー内のフレーム出力を検査します。

```sh
ffmpeg -f lavfi -i testsrc2=size=32x32:rate=8:duration=1 -an -c:v libx264 -pix_fmt yuv420p -movflags +faststart preview.mp4
ffmpeg -f lavfi -i testsrc2=size=32x32:rate=8:duration=1 -an -c:v libvpx-vp9 -pix_fmt yuv420p -deadline good -cpu-used 4 preview.webm
```
