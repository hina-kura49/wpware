<div align="center">

<img src="docs/logo.svg" width="96" height="96" alt="WPware のロゴ">

# WPware

**WordPress に仕込まれたものを、1 行も動かさずに見つける。**

[![CI](https://github.com/hina-kura49/wpware/actions/workflows/ci.yml/badge.svg)](https://github.com/hina-kura49/wpware/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/hina-kura49/wpware?sort=semver)](https://github.com/hina-kura49/wpware/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#ライセンス)
[![Rust](https://img.shields.io/badge/rust-1.95%2B-orange)](https://www.rust-lang.org)

**[製品ページ](https://hina-kura49.github.io/wpware/)** · [ダウンロード](#ダウンロード) · [使い方](#使い方) · [English](README.md) · 日本語

</div>

WPware は、WordPress のサイトに仕込まれた **Web シェル・裏口（バックドア）・改ざん** を探すコマンドです。1 つのファイルだけで動きます。
WordPress のフォルダを指定して動かすと、次の 3 つを順に行います。

1. すべてのファイルを wordpress.org の公式のチェックサム（ファイルの指紋）と照らし合わせます。
2. 照らし合わせで残ったファイルに、YARA のルールをかけます。
3. 何重にも隠されたコードを **実行せずに** ほどいて、隠れていたコードが何をするのかを見せます。

WPware は読むだけです。ファイルを書き込む・動かす・消すことも、PHP を実行することもしません。
結果は日本語（既定）か英語（`--lang en`）で出せます。ほかの道具に渡すための JSON と SARIF も出せます。

<p align="center">
  <img src="docs/demo-ja.gif" alt="wpware scan が .ico に隠れた Web シェルを見つけ、3 段の難読化をほどく様子" width="900">
</p>

## ダウンロード

お使いのコンピューターに合うファイルを選んでください。このリンクは、いつも一番新しい版を指します。

| OS | ファイル |
|---|---|
| Linux（x86_64） | [`wpware-linux-x86_64.tar.gz`](https://github.com/hina-kura49/wpware/releases/latest/download/wpware-linux-x86_64.tar.gz) |
| Linux（arm64） | [`wpware-linux-aarch64.tar.gz`](https://github.com/hina-kura49/wpware/releases/latest/download/wpware-linux-aarch64.tar.gz) |
| Linux・静的リンク版（x86_64 / arm64）— 古いサーバーやレンタルサーバー向け | [`wpware-linux-x86_64-musl.tar.gz`](https://github.com/hina-kura49/wpware/releases/latest/download/wpware-linux-x86_64-musl.tar.gz) · [`wpware-linux-aarch64-musl.tar.gz`](https://github.com/hina-kura49/wpware/releases/latest/download/wpware-linux-aarch64-musl.tar.gz) |
| macOS（Apple シリコン） | [`wpware-macos-aarch64.tar.gz`](https://github.com/hina-kura49/wpware/releases/latest/download/wpware-macos-aarch64.tar.gz) |
| macOS（Intel） | [`wpware-macos-x86_64.tar.gz`](https://github.com/hina-kura49/wpware/releases/latest/download/wpware-macos-x86_64.tar.gz) |
| Windows（x86_64） | [`wpware-windows-x86_64.zip`](https://github.com/hina-kura49/wpware/releases/latest/download/wpware-windows-x86_64.zip) |
| チェックサム | [`SHA256SUMS`](https://github.com/hina-kura49/wpware/releases/latest/download/SHA256SUMS) |

Linux やサーバーでは、次の 1 行で、取ってくる・壊れていないか確かめる・入れる、までできます。

```sh
f=wpware-linux-x86_64.tar.gz; u=https://github.com/hina-kura49/wpware/releases/latest/download
curl -fsSLO "$u/$f" && curl -fsSL "$u/SHA256SUMS" | grep " $f\$" | sha256sum -c - \
  && tar -xzf "$f" wpware && sudo install wpware /usr/local/bin/
```

macOS では `wpware-macos-aarch64.tar.gz`（Intel なら `-x86_64`）を使い、`sha256sum -c -` の代わりに `shasum -a 256 -c -` を使います。
Windows では zip を展開し、PowerShell から `wpware.exe` を動かします。

Rust 1.95 以降があれば、自分でビルドして入れることもできます。

```sh
cargo install --locked --git https://github.com/hina-kura49/wpware wpware
```

これまでの版は [Releases](https://github.com/hina-kura49/wpware/releases) にあります。

## 使い方

```sh
# サイトを調べる（wp-includes/ があるフォルダを指定します）
wpware scan /var/www/html

# 「高」と「重大」だけを表示する
wpware scan /var/www/html --show high

# スクリプトでは終了コードを使う: 0 問題なし · 2 低/中 · 3 高 · 4 重大
wpware scan /var/www/html --fail-on high || echo "このサイトを確認する"
```

見つかったものごとに、**どのファイルか**・**なぜ怪しいか**・**次に何をするか** を出します。隠されたコードなら、ほどいた中身も出します。
オプションの一覧は [詳しい使い方](#詳しい使い方) にあります。

## こんなときに使います

- **「サイトを開くと迷惑なサイトに飛ばされる」と相談されたとき。** サイトを写して（または SSH で入って）`wpware scan` を動かします。書き換えられた本体のファイル、検索エンジンから来た人だけを飛ばす `.htaccess` の設定、それを仕込んだ `uploads` の中の裏口とその中身が、1 分ほどで分かります。
- **使っているプラグインの脆弱性が公表されたとき。** 更新はしたけれど、その前に入り込まれていないか。そのプラグインの公式の版と違うファイルや、あるはずのない PHP のファイルが出るので、対応を始めるべきかどうかを決められます。
- **サーバーを毎晩確かめたいとき。** cron で `--fail-on high` を付けて動かします。重いものが見つかったときだけ 0 以外で終わるので、Web シェルが置かれた夜だけメールが届き、ほかの夜は静かです。
- **GitHub のコードスキャンで見たいとき。** サイトを Git で管理しているなら、GitHub Action が SARIF を書いて送るので、push のたびに **Security → Code scanning** に結果が出ます。

## WPware の特長

WordPress が乗っ取られたとき、最初に知りたいのは「どのファイルを触られたか」です。よくある方法は、乗っ取られたサイトの中で動くプラグインを使う、サーバーに PHP のスクリプトを置く、有料のサービスに頼む、のどれかです。WPware は、これらとは違うやり方で調べます。

| | |
|---|---|
| **読むだけ** | ファイルを書き込む・動かす・消すことはしません。PHP も実行しません。難読化をほどくのも、Rust で書き直した文字列の変換だけで行います。 |
| **まず公式のファイルと照合** | 公式のチェックサムと一致したファイルは、検査の対象から外します。残るのは「変わったもの」だけです。そのため、正常なサイトでは何も出ません。WordPress 7.1.5（日本語版）に人気のプラグインを 5 つ入れて調べたところ、19,621 ファイルで **誤検知は 0 件** でした。 |
| **隠れていた中身を見せる** | 「難読化されたコードがあります」で終わりにしません。`base64_decode` → `gzinflate` → `str_rot13` → … と順にほどき、`system($_POST['c']);` のように、元のコードを見せます。 |
| **自動化しやすい** | ファイル 1 つで動き、PHP・Python・データベースは要りません。終了コードで深刻度が分かり、SARIF の出力は GitHub のコードスキャンにそのまま渡せます。GitHub Action も用意しています。 |
| **使いやすいライセンス** | MIT か Apache-2.0 を選べます。検知のルールは、このために一から書きました。 |

## 何を見つけるか

| ID | 深刻度 | 内容 |
|---|---|---|
| `core.modified` | 高 | WordPress 本体のファイルが、公式のものと違う |
| `core.unknown_file` | 高 | `wp-admin/`・`wp-includes/`・ルートの `wp-*` に、公式に無いファイルがある |
| `core.missing` | 参考 | 公式のファイルが無い |
| `core.update_interrupted` | 中 | WordPress 本体の更新が途中で止まっている（`.maintenance` や `wp-content/upgrade/` の更新用のファイルが残っている）。新しい版と一致するファイルは「書き換え」として出さない |
| `plugin.modified` | 高 | プラグインのファイルが、wordpress.org で配っている同じ版のものと違う |
| `plugin.unknown_file` | 中 | プラグインの同じ版に無い PHP のファイルがある |
| `yara.eval_of_decoded_string` | 重大 | 復号した文字列を `eval` / `assert` / `create_function` で実行している |
| `yara.request_to_command` | 重大 | 外から送られた値を、そのまま OS のコマンドとして実行している |
| `yara.request_to_eval` | 重大 | 外から送られた値を、そのまま `eval` / `assert` に渡している |
| `yara.request_as_function_name` | 重大 | 外から送られた値を関数名として呼んでいる（`$_GET['f']($_GET['a'])`） |
| `yara.auth_bypass_backdoor` | 重大 | 外からの合図で、ログインさせる・管理者を作る |
| `yara.preg_replace_eval_modifier` | 重大 | `preg_replace` の `/e`（置き換えた結果をコードとして実行する） |
| `yara.variable_function_from_request` | 高 | 外から送られた値を変数に入れ、その変数を関数として呼んでいる |
| `yara.decode_chain` | 高 | 復号の関数を 2 段以上重ねている |
| `yara.file_manager_shell` | 高 | 外から送られた値で、ファイルを書く・アップロードされたファイルを動かす |
| `yara.php_in_image` | 高 | PNG・JPEG・GIF・ICO の中に PHP のコードがある |
| `yara.known_shell_marker` | 高 | 公開された解析記事で知られている Web シェルの目印がある |
| `yara.char_obfuscated_function` | 中 | `chr()` や `\x` を使って、関数名を 1 文字ずつ組み立てている |
| `location.php_in_uploads` | 高 | `wp-content/uploads` の中に PHP のファイルがある |
| `location.php_code_in_uploads` | 高 | `uploads` の中の PHP 以外のファイルに、PHP のコードが入っている |
| `location.php_disguised_as_image` | 高 | 拡張子は画像なのに、中身が PHP |
| `location.lookalike_name` | 高 | 公式のファイルに似せた名前（`wp-c0nfig.php` など） |
| `location.double_extension` | 中 | 拡張子が二重になっている（`shell.php.jpg` など） |
| `location.mu_plugin` | 低 | `mu-plugins` の中のファイル（必ず動き、管理画面から止められない） |
| `config.image_as_php` | 重大 | 画像を PHP として動かす設定 |
| `config.auto_prepend_file` | 高 | すべての PHP の前後に、別のファイルを読み込ませる設定 |
| `config.conditional_redirect` | 高 | 検索エンジンやスマートフォンから来た人だけを、外のサイトへ転送する設定 |
| `heuristic.obfuscation` | 低〜中 | 統計で見た、難読化されたコードの特徴 |
| `deobf.layers` | 中〜重大 | ほどくことができた、隠されたコード |
| `hardening.config_backup` | 中 | 拡張子が `.php` でない `wp-config.php` の控えがある（中身がそのまま送られる） |
| `hardening.display_errors` | 低 | `.user.ini`・`php.ini`・`.htaccess` で `display_errors` がオン |
| `hardening.wp_debug_display` | 低 | `WP_DEBUG` がオンで、`WP_DEBUG_DISPLAY` をオフにしていない |
| `hardening.config_world_readable` | 低 | `wp-config.php` をほかのユーザーも読める（Unix） |
| `hardening.exposed_backup` | 低 | データベースの書き出しやサイトのバックアップが公開の場所にあり、`.htaccess` で守られていない |
| `hardening.file_edit_allowed` | 参考 | `DISALLOW_FILE_EDIT` が無く、管理画面のエディターで PHP を書き換えられる |

## 詳しい使い方

```text
wpware scan [オプション] <フォルダ>
```

| オプション | 意味 |
|---|---|
| `--json` | JSON で出す。結果のすべて（調べなかったファイル・メモも含む）が入ります |
| `--sarif` | SARIF 2.1.0 で出す。GitHub のコードスキャンなどで読めます |
| `-o, --output <FILE>` | 結果を画面ではなくファイルに書く |
| `--offline` | 通信しない。手元に保存したチェックサムだけを使い、保存が無いものは「照合できなかった」と結果に書きます |
| `--no-checksums` | 公式のファイルとの照合をしない |
| `--cache-dir <DIR>` | チェックサムを保存する場所。既定は `$XDG_CACHE_HOME/wpware` です。macOS では `~/Library/Caches/wpware`、Windows では `%LOCALAPPDATA%\wpware` になります |
| `--rules <FILE>` | 自分の YARA のルールを足す。何度でも指定できます |
| `--max-size <BYTES>` | これより大きいファイルは読まない（既定は 16 MiB）。読まなかったファイルは結果に書きます |
| `--fail-on <LEVEL>` | この深刻度以上が見つかったら、0 以外で終わる（既定は `low`） |
| `--baseline <FILE>` | 基準のファイルと比べ、新しく出たものだけを出す。初回はファイルを作る。[新しく出たものだけを出す](#新しく出たものだけを出す) を参照 |
| `--update-baseline` | 比べたあと、基準を今の状態に置き換える |
| `--show <LEVEL>` | 文章の結果に出す深刻度の下限（既定は `low`） |
| `--ignore-file <FILE>` | 確認済みのものを、TOML のファイルに書いて除外する（[確認済みのものを除外する](#確認済みのものを除外する) を参照） |
| `--emit-ignore` | 結果の代わりに、今の結果から除外のファイルの下書きを出す |
| `--lang <ja\|en>` | 結果の言葉。題名・理由・次にすることを、どの形式でもこの言葉で出す（既定は `ja`。`en` で英語） |

### 終了コード

| コード | 意味 |
|---|---|
| `0` | `--fail-on` 以上のものは見つからなかった |
| `1` | エラー（フォルダが無い、ルールが読めない など） |
| `2` | いちばん深刻なものが「低」か「中」 |
| `3` | いちばん深刻なものが「高」 |
| `4` | いちばん深刻なものが「重大」 |

### 確認済みのものを除外する

サイトによっては、出て当然のものがあります。たとえば、ホスティング会社が `mu-plugins` に置くファイルです。確認が済んだものは除外のファイルに書いておくと、次からは新しい問題だけが出ます。

```sh
wpware scan /var/www/html --emit-ignore > wpware-ignore.toml   # 今の結果から下書きを作る
$EDITOR wpware-ignore.toml                                       # 確認したものだけ残し、理由を書く
wpware scan /var/www/html --ignore-file wpware-ignore.toml
```

```toml
[[ignore]]
rule = "location.mu_plugin"                    # ルール ID（すべてなら "*"）
path = "wp-content/mu-plugins/hosting-*.php"   # パターン: *, **, ?
sha256 = "9f86d081884c7d65…"                   # 任意。付けるのがおすすめ
reason = "ホスティング会社が置いたもの"            # 必須
```

- 1 つの項目は、書いた欄が **すべて** 合ったときだけ効きます。
- `sha256`（中身のハッシュ）を書くと、ファイルが書き換えられた時点で除外が外れます。確認済みのファイルが後から改ざんされても、また結果に出ます。`--emit-ignore` は自動でハッシュを書きます。
- 除外したものも消えてはいません。文章の結果には件数が出て、`--json` には `suppressed` に一覧が入ります。
- **除外のファイルはサイトの外に置いてください。** 調べるフォルダの中から勝手に読むことはしません。中にあるファイルを指定したときは注意を出します。サイトに書き込める攻撃者が、除外のファイルで自分のファイルを隠せてしまうためです。

### データベースを調べる

乗っ取りの跡は、ファイルではなくデータベースに残ることもあります。`wpware db` は `wp-config.php` から接続先を読み（実行はしません）、**読むだけのトランザクション**の中で SELECT 文だけを流します。

```sh
wpware db /var/www/html
wpware db /var/www/html --days 7 --fail-on high --json -o db.json
```

| ID | 深刻度 | 内容 |
|---|---|---|
| `db.option_php_payload` | 高 | オプションに、eval と解読の関数を組み合わせたコードがある（ほどいた中身も出す） |
| `db.option_obfuscated_script` | 高 | オプション（ウィジェットやテーマの設定）に、難読化したスクリプトがある |
| `db.post_obfuscated_script` | 高 | 公開中の記事に、`eval`・`atob`・`fromCharCode`・`document.write` などを使ったスクリプトがある |
| `db.post_hidden_iframe` | 高 | 公開中の記事に、大きさ 0 や非表示の iframe がある |
| `db.admin_recent` | 高 | `--days`（既定 30 日）以内に登録された管理者がいる |
| `db.siteurl_mismatch` | 中 | `siteurl` と `home` のドメインが違う |
| `db.post_external_script` | 中 | 公開中の記事が、ほかのドメインのスクリプトを読み込んでいる |
| `db.active_plugin_missing` | 低 | 有効になっているプラグインのファイルが無い |
| `db.admins` / `db.users_recent` | 参考 | 管理者の一覧と、最近登録したユーザー |

- 接続先は、`wp-config.php` に文字列で書かれている必要があります。パスワードを環境変数から読む設定なら、`WPWARE_DB_PASSWORD` に入れてください。別の場所の `wp-config.php` は `--config` で指定します。
- `DB_HOST` は `host`・`host:port`・`host:/path/to/socket` に対応します。`localhost` は PHP と同じく、いつものソケットを使います。
- 通信は暗号化しないので、サーバーの上で（または SSH のトンネル越しに）動かしてください。パスワードは出力に出しません。

### 新しく出たものだけを出す

何度も調べるときは、サイトの外に「基準（baseline）」のファイルを置きます。初回の実行で作られ、次からは基準にあった指摘を省き、基準のあとに増えた・変わった・消えた PHP とサーバーの設定のファイル（`.htaccess`・`.user.ini`・`php.ini`・`web.config`）を知らせます。

```sh
wpware scan /var/www/html --baseline ~/.wpware/site.json --fail-on medium
```

| ID | 深刻度 | 内容 |
|---|---|---|
| `baseline.added` | 中 | 基準のときに無かった PHP・設定のファイル |
| `baseline.modified` | 低 | 中身が変わった PHP・設定のファイル |
| `baseline.removed` | 参考 | 消えた PHP・設定のファイル |

- wordpress.org の公式のファイルと一致するものは「変化」として出さないので、本体やプラグインの更新では静かです。テーマの編集や、有料のプラグインの更新は出ます。
- 基準は**自動では更新しません**。仕込まれたファイルは、確認して `--update-baseline` を付けて 1 回動かすまで、毎回出続けます。
- 基準のファイルに入るのは、パス・大きさ・SHA-256 だけで、ファイルの中身は入りません。攻撃者に書き換えられないよう、サイトの外に置いてください。

### 毎晩 cron で調べる

レンタルサーバー（管理者の権限は無いが、SSH と cron は使える）なら、手順書 [レンタルサーバーで毎晩見張る](docs/shared-hosting.ja.md) に沿って設定できます。

```cron
# 新しく「中」以上が出たときだけ、結果をメールで送る
0 3 * * *  wpware scan /var/www/html --baseline ~/.wpware/site.json --fail-on medium > /tmp/wpware.txt 2>&1 || mail -s "WPware: $(hostname) を確認" you@example.com < /tmp/wpware.txt
```

### GitHub Action として使う

サイトのファイルを Git で管理しているなら、見つかったものを **Security → Code scanning** に表示できます。

```yaml
name: WPware
on: [push, workflow_dispatch]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: hina-kura49/wpware@v1
        with:
          path: public_html   # wp-includes/ があるフォルダ
          fail-on: high       # info | low | medium | high | critical
```

この Action は次のように動きます。

1. 配布しているファイルを取ってきて、`SHA256SUMS` で確かめる
2. 結果を `wpware.sarif` に書く
3. その結果をコードスキャンに送る

送らないときは `upload-sarif: "false"` を指定します。`@v1` は 1.x の一番新しい版を使います。版を固定したいときは `@v1.0.0` と書きます。

### インターネットにつながらないサーバーで使う

つながる PC で一度調べてから、保存したチェックサムのフォルダをサーバーに写し、`--offline` を付けて調べます。

```sh
wpware scan ./サイトの写し --cache-dir ./wpware-cache             # つながる PC
wpware scan /var/www/html --cache-dir ./wpware-cache --offline   # サーバー
```

## 安全のための決まり

- **書き込まない。** ファイルは読むためにだけ開きます。隔離の機能を作るとしても、別のコマンドとして分けます。
- **実行しない。** PHP を実行することも、読み込むこともしません。ほどくための関数は、どれも Rust で書いた小さな関数です。出てくる大きさと、ほどく段の数に上限があります。
- **フォルダの外に出ない。** シンボリックリンクはたどらず、「調べなかったファイル」として結果に書きます。ファイルを読むたびに、普通のファイルかどうかを確かめ直します。
- **上限を設ける。** 1 ファイルの大きさ、YARA の検査の時間、ほどく段の数と出てくる大きさに上限があります。
- **通信は最小限。** 通信するのは `api.wordpress.org` と `downloads.wordpress.org` だけで、チェックサムを取るときだけです。版やプラグインの名前は、URL や保存先のパスに入れる前に形を確かめます。
- **ルールの出どころ。** 検知のルールは、公開されている情報だけをもとに書きました。実際の案件で取り出した検体や、取引先の情報は使っていません。
- **本物の検体を置かない。** テストの材料は、テストの中でその場で組み立てる無害な合成のサンプルです。

## 見つけられないもの

**「何も見つからなかった」は「安全だ」という意味ではありません。** 特に、次のものは見えません。

- **データベースの中。** 投稿や設定に入れられた `<script>` や、勝手に作られた管理者のアカウントは、ファイルではなく MySQL の中にあります。
- **wordpress.org に無いプラグイン・テーマ。** 有料のものなどは、チェックサムと照合できません（中身の検査はします）。テーマのチェックサムは、wordpress.org が公開していません。
- **動かしてみないと分からない難読化。** たとえば、いくつものファイルにまたがって、変数から関数名を組み立てるものです。
- **指定したフォルダの外。** 同じサーバーのほかのサイト、cron の設定、OS そのもの。

乗っ取られた疑いがあるときは、何かを消したり直したりする **前に**、サイトの丸ごとのバックアップとアクセスの記録を保存してください。そのうえで、できれば専門家に相談してください。

## よくある質問

<details>
<summary><b>見つかったファイルは、消してもいいですか？</b></summary>

まだ消さないでください。先に、データベースとアクセスの記録も含めたバックアップを取り、ファイルの日時を控えます。日時は、いつ侵入されたかの手がかりになります。そのうえで、公式のファイルと見比べるか、結果に出ている「ほどいた中身」を確認します。入り込まれた穴をふさがずに Web シェルだけ消しても、たいていはまた置かれます。
</details>

<details>
<summary><b>誤検知が出ました。</b></summary>

ルールは、見落とすより多めに知らせる方に寄せています。ルールの ID と、それが反応する **無害で最小の** コード片を添えて、issue で教えてください（本物のファイルは貼らないでください）。翻訳の `*.l10n.php` のように、配列を返すだけの生成されたファイルは、統計の検査から外してあります。
</details>

<details>
<summary><b>ファイルをどこかに送っていませんか？</b></summary>

送っていません。外に出るのは wordpress.org へのチェックサムの問い合わせだけです。問い合わせに含まれるのは、WordPress の版と言語、プラグインの名前と版だけです。`--offline` を付ければ、何も送りません。
</details>

## 開発する人へ

### しくみ

```mermaid
flowchart LR
    A[フォルダをたどる<br/>リンクはたどらない・大きさの上限] --> B{公式の<br/>チェックサム}
    B -- 一致 --> OK[公式のファイルとして<br/>検査から外す]
    B -- 不一致・一覧に無い --> C[場所の検査<br/>uploads・.htaccess・名前]
    C --> D[YARA-X のルール]
    D --> E[統計の検査<br/>エントロピー・長い行]
    E --> F[難読化をほどく<br/>実行しない]
    F -->|ほどいた中身| D
    F --> R[結果<br/>日本語・JSON・SARIF]
```

1. **公式のファイルとの照合**
   - `wp-includes/version.php` を文字列として読み、版と言語を調べます。
   - 同じ版・同じ言語の公式のチェックサムを `api.wordpress.org` から取ってきて比べます。
   - wordpress.org で配っているプラグインは、同じ版のチェックサムと比べます。
   - 取ってきたチェックサムは手元に保存するので、次からは `--offline`（通信しない）でも照合できます。
2. **場所の検査**
   - どこにあるファイルか、どんな名前かを見ます。
   - 例: `uploads` の中の PHP、PHP の入った画像、`.htaccess` の仕込み、`mu-plugins`、公式のファイルに似せた名前。
3. **ルールによる検知**
   - [YARA-X](https://github.com/VirusTotal/yara-x) のルールで、Web シェルによくある書き方を探します。
   - ルールは本体に組み込んであります。`--rules` で自分のルールも足せます。
4. **統計による検知**
   - 圧縮や難読化をしたコードに出やすい特徴を探します。
   - 行がとても長い、文字の偏り（エントロピー）が大きい、区切りの無い長い文字列が続く、の 3 つです。
5. **難読化をほどく**
   - 文字列に `base64_decode('…')` などをかけている部分を、Rust で 1 段ずつ計算します。
   - ほどいた中身にも、もう一度ルールをかけます。そのため「隠れていたコードが何をするか」まで結果に出せます。

### ソースからビルドする

Rust 1.95 以降が要ります。

```sh
cargo install --locked --git https://github.com/hina-kura49/wpware wpware
# 手元に clone したなら
cargo build --release --locked -p wpware
```

### 協力のしかた

issue と pull request を歓迎します。特に、新しい検知のルールは助かります。ルールには次の 3 つを添えてください。

1. もとにした **公開の** 解析記事へのリンク
2. 無害な合成のテスト
3. 正常な WordPress で何も出ないことの確認

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo deny check
```

デモの GIF は `vhs docs/demo-ja.tape`（英語版は `docs/demo-en.tape`）で作り直せます。必要な準備は、台本のファイルの冒頭に書いてあります。

### 参考にした OSS

コードは写さず、考え方だけを参考にしています。

| OSS | ライセンス | 参考にしたこと |
|---|---|---|
| [wp-cli/checksum-command](https://github.com/wp-cli/checksum-command) | MIT | 公式のチェックサムと照合する流れと、照合する範囲 |
| [php-malware-finder](https://github.com/jvoisin/php-malware-finder) | LGPL-3.0 | 「外からの入力 → 復号 → 危ない関数」のつながりで見ること |
| [linux-malware-detect](https://github.com/rfxn/linux-malware-detect) | GPL-2.0 | 手間の少ない検査から順に、段階を分けて絞ること |
| [NeoPI](https://github.com/CiscoCXSecurity/NeoPI) | CC BY-SA 3.0 | エントロピーなどの統計で、難読化を見つけること |
| [PHP-Antimalware-Scanner](https://github.com/marcocesarato/PHP-Antimalware-Scanner) | GPL-3.0 | パターンごとに ID・深刻度・説明を持たせること、SARIF で出すこと |
| [wordfence-cli](https://github.com/wordfence/wordfence-cli) | GPL-3.0 | 結果と、進み具合の表示を分けること |

検知のエンジンには [YARA-X](https://github.com/VirusTotal/yara-x)（BSD-3-Clause）をライブラリとして組み込んでいます。

### これからの予定

- [ ] プラグイン・テーマの脆弱性を、（名前, 版）で照合する（公開されたデータを使う）
- [ ] ファイルを移してハッシュを記録する `quarantine`（隔離）のコマンドを、別に明示して作る

## セキュリティ

WPware そのものの脆弱性を見つけたときは、公開の issue ではなく、非公開で知らせてください。詳しくは [SECURITY.md](SECURITY.md) を見てください。

## ライセンス

次のどちらかを選んで使えます。

- MIT License（[LICENSE-MIT](LICENSE-MIT)）
- Apache License, Version 2.0（[LICENSE-APACHE](LICENSE-APACHE)）

組み込んでいるライブラリのライセンスは [THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md) にまとめています。

## 作者

kura · [ポートフォリオ](https://hina-kura49.github.io/portfolio/) · [GitHub](https://github.com/hina-kura49) · [X](https://x.com/hkurashina49) · [Instagram](https://www.instagram.com/hina_kura49/) · [Facebook](https://www.facebook.com/profile.php?id=61597175063829)
