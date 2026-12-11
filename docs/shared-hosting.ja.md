# レンタルサーバー（共用サーバー）で毎晩見張る

WordPress のサイトの多くは、共用のレンタルサーバーで動いています。管理者の権限は無く、常駐するソフトも入れられませんが、たいてい SSH と cron は使えます。
それだけで WPware を見張り役にでき、**新しく何かが見つかった夜だけメールが届く**ようにできます。

[English](shared-hosting.md)

## 1. 管理者の権限なしで入れる

静的にリンクした版（`-musl`）を使います。サーバーの部品が古く、普通の Linux 版だと `GLIBC_2.xx not found` と言われて動かないサーバーでも動きます。

```sh
mkdir -p ~/bin ~/.wpware && cd ~/bin
f=wpware-linux-x86_64-musl.tar.gz; u=https://github.com/hina-kura49/wpware/releases/latest/download
curl -fsSLO "$u/$f" && curl -fsSL "$u/SHA256SUMS" | grep " $f\$" | sha256sum -c - \
  && tar -xzf "$f" wpware && rm "$f"
~/bin/wpware --version
```

`x86_64` と `aarch64` のどちらが要るかは、`uname -m` で分かります。

## 2. 最初に一度、サイトを見る

```sh
~/bin/wpware scan ~/example.com/public_html --show medium
~/bin/wpware db   ~/example.com/public_html
```

最初の検査で、公式のチェックサムを `~/.cache/wpware` に保存します（次からは使い回します）。
見つかったものを確かめてください。確認して問題ないものは、[除外のファイル](../README.ja.md#確認済みのものを除外する)に書けます。

そのうえで、次から比べる基準（baseline）を作ります。

```sh
~/bin/wpware scan ~/example.com/public_html --baseline ~/.wpware/example.json --update-baseline
```

`~/.wpware` は、**公開のフォルダの外**に置いてください。サイトに書き込める攻撃者に、基準を書き換えられないようにするためです。

## 3. 毎晩動かすスクリプト

`~/bin/wpware-nightly.sh` という名前で保存し、`chmod 700` しておきます。何も無い夜は何も出力しないので、cron からメールは来ません。

```sh
#!/bin/sh
# 毎晩の WPware の検査。確かめるべきものがあるときだけ結果を出す。
SITE="$HOME/example.com/public_html"
STATE="$HOME/.wpware"
WPWARE="$HOME/bin/wpware"

files=$("$WPWARE" scan "$SITE" --baseline "$STATE/example.json" --fail-on medium --show medium 2>&1)
files_code=$?
db=$("$WPWARE" db "$SITE" --fail-on high --show high 2>&1)
db_code=$?

if [ "$files_code" -ne 0 ] || [ "$db_code" -ne 0 ]; then
  printf 'WPware: %s で確かめるべきものが見つかりました\n\n== ファイル（終了コード %s）==\n%s\n\n== データベース（終了コード %s）==\n%s\n' \
    "$(hostname)" "$files_code" "$files" "$db_code" "$db"
fi
```

- `scan --baseline … --fail-on medium`: 新しい Web シェル、公式の配布物以外で増えた・変わった PHP、基準のときに無かった「中」以上のもの。
- `db --fail-on high`: データベースに仕込まれたスクリプトやコード、30 日以内に作られた管理者。
- 終了コード `1`（フォルダの間違いや、データベースにつなげないなどのエラー）のときも知らせます。

## 4. cron に登録する

サーバーの管理画面の「cron 設定」（または `crontab -e`）に登録します。cron は、ジョブが出力したものをメールで送ります。

```cron
MAILTO=you@example.com
17 3 * * *  $HOME/bin/wpware-nightly.sh
```

管理画面によっては、`MAILTO` の代わりに「実行結果をメールで送る」の欄があります。
ほかの人と同時に始まらないよう、分は `0` 以外にするのがおすすめです。

**毎時か毎晩か:** ふつうのサイトなら、1 回の検査は数秒です。たいていのサイトは毎晩で十分です。小さなサイトで、サーバーの決まりが許すなら、毎時でもかまいません。

## 5. 何かを更新したあと

WordPress 本体と、wordpress.org のプラグインの更新は、公式のチェックサムと一致するので静かです。
テーマの編集や有料のプラグインの更新は、`baseline.added` / `baseline.modified` として出ます。受け入れるまで毎晩出続けるので、確かめたら次を動かします。

```sh
~/bin/wpware scan ~/example.com/public_html --baseline ~/.wpware/example.json --update-baseline
```

## 6. WPware を新しく保つ

ときどき 1. をやり直してください。新しい版で、検出のルールや直しが増えます。同じ大きな版の中では、基準のファイルはそのまま使えます。

## うまくいかないとき

| 症状 | 原因と直し方 |
|---|---|
| `GLIBC_2.xx not found` | 普通の Linux 版を入れています。1. の `-musl` のファイルを使ってください |
| `データベースにつなげません` | `wp-config.php` の接続先に、シェルから届かないか、環境変数から設定を読んでいます。`WPWARE_DB_PASSWORD` を設定するか、`--config` を使ってください |
| 同じファイルのことで毎晩メールが来る | 基準に入っていません。確かめてから `--update-baseline` を付けて動かす（または除外のファイルに書く）と止まります |
| チェックサムが無い（`--offline` のメモ） | サーバーから wordpress.org に届きません。別の機械の `~/.cache/wpware` を写してください。[インターネットにつながらないサーバーで使う](../README.ja.md#インターネットにつながらないサーバーで使う) を参照 |
