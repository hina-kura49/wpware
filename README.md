# WPware

[English](README.en.md)

WordPress のサイトに仕込まれた **Web シェル・バックドア（裏口）・改ざん** を見つけるコマンドです。Rust で書かれています。
サーバーの WordPress のフォルダを指定して動かすと、怪しいファイルを **日本語で** 一覧にし、それぞれに「深刻度・場所・理由・次にすること」を付けて出します。

- **ファイルは読むだけ** です。消す・書き換える・動かすことはしません。
- **PHP は決して実行しません。** 難読化をほどくときも、文字列の変換だけで行います。
- 外と通信するのは、wordpress.org から公式のチェックサムを取るときだけです（`--offline` を付ければ通信しません）。

```
$ wpware scan /var/www/html
WPware 0.1.0 — /var/www/html
WordPress 7.1.5（ja）
ファイル 19622 件を調べました（うち 17139 件は公式のファイルと一致したので、中身の検査を省きました）

[重大] wp-content/uploads/2024/01/cache.ico
  復号した文字列をそのまま実行
  理由: eval / assert などの「文字列をコードとして動かす」関数に、base64_decode・gzinflate・str_rot13 などで戻した文字列が渡っています。…
  ほどいた中身: 3 段の難読化（str_rot13 → gzinflate → base64_decode）をほどくと、次のコードになります（eval で実行される形）
    system($_POST['c']);
  次にすること: Web シェル・裏口の可能性が高いです。ファイルを消す前に、サイトの丸ごとのバックアップとアクセスの記録を保存し、専門家に相談してください。

[高] wp-includes/load.php
  WordPress 本体のファイルが書き換えられている
  …
まとめ: 重大 1 / 高 3 / 中 0 / 低 0 / 参考 0
```

## 入れ方

[Releases](https://github.com/hina-kura49/wpware/releases) から、使う OS のファイルを取ってきて展開します。`SHA256SUMS` で、壊れていないか・すり替えられていないかを確かめられます。

```sh
sha256sum -c SHA256SUMS --ignore-missing
```

Rust がある環境なら、ソースから作ることもできます。

```sh
cargo install --git https://github.com/hina-kura49/wpware wpware
```

## 使い方

```sh
wpware scan <WordPress のフォルダ>            # 日本語の結果
wpware scan <フォルダ> --json -o result.json  # JSON
wpware scan <フォルダ> --sarif -o wpware.sarif # SARIF（GitHub のコードスキャンに渡せる形式）
wpware scan <フォルダ> --offline               # 通信しない（保存してあるチェックサムだけで照合）
```

| オプション | 意味 |
|---|---|
| `--json` / `--sarif` | 結果の形式を変える（指定しなければ日本語の文章） |
| `-o, --output <FILE>` | 結果をファイルに書く |
| `--offline` | 通信しない。チェックサムが手元に無いものは照合を飛ばし、そのことを結果に書く |
| `--no-checksums` | 公式のファイルとの照合をしない |
| `--cache-dir <DIR>` | チェックサムの保存先（既定は `~/.cache/wpware`、macOS は `~/Library/Caches/wpware`） |
| `--rules <FILE>` | 自分の YARA のルールを足す（何度でも指定できる） |
| `--max-size <BYTES>` | これより大きいファイルは読まない（既定は 16 MiB。読まなかったファイルは結果に書く） |
| `--fail-on <LEVEL>` | この深刻度以上が見つかったら 0 以外で終わる（既定は `low`） |
| `--show <LEVEL>` | 日本語の結果に出す深刻度の下限（既定は `low`。`info` にすると全部出す） |

### 終了コード

cron や CI で使えるように、見つかったものの深刻度で終了コードが変わります。

| コード | 意味 |
|---|---|
| 0 | `--fail-on` 以上のものは見つからなかった |
| 1 | エラー（フォルダが無い、ルールが読めない など） |
| 2 | 深刻度「低」「中」が見つかった |
| 3 | 深刻度「高」が見つかった |
| 4 | 深刻度「重大」が見つかった |

### GitHub Action として使う

サイトのファイルを Git で管理しているなら、Action として使えます。結果は GitHub のコードスキャンに表示されます。

```yaml
permissions:
  contents: read
  security-events: write
jobs:
  wpware:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: hina-kura49/wpware@v0.1.0
        with:
          path: public_html
          fail-on: high
```

## 何を見つけるか

1. **公式のファイルとの照合**
   `wp-includes/version.php` から版と言語を読み、wordpress.org の公式のチェックサムと比べます。
   - 中身が違う本体のファイル
   - 本体のフォルダ（`wp-admin`・`wp-includes`・ルートの `wp-*`）にある、公式に無いファイル
   - 無くなった公式のファイル

   wordpress.org で配っているプラグインは、版ごとのチェックサムとも照合します。公式と一致したファイルは、中身の検査を省きます（誤検知が減り、速くなります）。
2. **Web シェル・裏口の検知**（[YARA-X](https://github.com/VirusTotal/yara-x) のエンジンと、WPware のために書いたルール）
   - `eval` / `assert` / `create_function` / `preg_replace` の `/e` に、`base64_decode` / `gzinflate` / `str_rot13` / `hex2bin` などの復号が重なるもの
   - `$_GET` / `$_POST` / `$_REQUEST` / `$_COOKIE` の値が、`system` / `exec` / `passthru` / `shell_exec` や、変数を使った関数の呼び出しにそのまま渡るもの
   - 管理者を勝手に作る・勝手にログインさせる処理
   - 画像の中に埋め込んだ PHP
3. **統計で見つける難読化**
   行がとても長い、文字の偏り（エントロピー）が大きい、区切りの無い長い文字列が続く、といった特徴で見つけます。
4. **怪しい場所のファイル**
   - `wp-content/uploads` の中の PHP
   - 画像の拡張子なのに中身が PHP のファイル、二重の拡張子
   - `.htaccess` / `.user.ini` の `auto_prepend_file`
   - 検索エンジンやスマートフォンから来た人だけを別のサイトへ飛ばす設定
   - 画像を PHP として動かす設定
   - `mu-plugins` の中のファイル
   - 公式のファイルに似せた名前（`wp-c0nfig.php` など）
5. **難読化をほどいて見せる**
   base64・gzinflate・rot13・hex・strrev・urldecode などの重ねがけを、**実行せずに** 順番にほどきます。ほどいた中身も、もう一度ルールにかけます。

## 見つけられないもの

- データベースの中に仕込まれたもの（投稿・オプションに入れたスクリプトや、不正な管理者のアカウント）
- 変数を何段も経由するなど、PHP を実際に動かさないと分からない難読化
- wordpress.org に無いプラグイン・テーマ（有料のものなど）の改ざん。照合はできませんが、中身の検査はします。
- サーバーの外（ほかのアカウント、OS、ほかのサイト）に置かれたもの

**「何も見つからなかった」は「安全だ」という意味ではありません。** 改ざんが疑われるときは、専門家に相談してください。

## 安全のための決まり

- ファイルは読むだけです。隔離などの機能を作るとしても、別のコマンドとして分けます。
- PHP は実行しません。
- 指定したフォルダの外へは、シンボリックリンクをたどって出ません（リンクは「調べていないファイル」として結果に書きます）。
- 大きすぎるファイルは、上限のところで止めます。
- 通信するのは `api.wordpress.org` と `downloads.wordpress.org` だけです。
- 検知のルールは、公開されている情報だけから書いています。実際の案件で取り出した検体や、取引先の情報は使っていません。
- テストの材料は、テストの中でその場で組み立てる無害な合成のサンプルです。本物の Web シェルはリポジトリに置いていません。

## 参考にした OSS

コードやルールは写さず、考え方だけを参考にしています。

| OSS | ライセンス | 参考にしたこと |
|---|---|---|
| [wp-cli/checksum-command](https://github.com/wp-cli/checksum-command) | MIT | 公式のチェックサムと照合する流れ、照合する範囲 |
| [php-malware-finder](https://github.com/jvoisin/php-malware-finder) | LGPL-3.0 | 「外からの入力 → 復号 → 危ない関数」のつながりで見ること |
| [linux-malware-detect](https://github.com/rfxn/linux-malware-detect) | GPL-2.0 | 安い検査から順に段階を分けて絞ること |
| [NeoPI](https://github.com/CiscoCXSecurity/NeoPI) | CC BY-SA 3.0 | エントロピーなどの統計で難読化を見つけること |
| [PHP-Antimalware-Scanner](https://github.com/marcocesarato/PHP-Antimalware-Scanner) | GPL-3.0 | パターンごとに ID・深刻度・説明を持たせること、SARIF での出力 |
| [wordfence-cli](https://github.com/wordfence/wordfence-cli) | GPL-3.0 | 結果と進み具合の表示を分けること |
| [YARA-X](https://github.com/VirusTotal/yara-x) | BSD-3-Clause | 検知のエンジンとして組み込んでいます |

## ライセンス

次のどちらかを選んで使えます。

- [MIT License](LICENSE-MIT)
- [Apache License 2.0](LICENSE-APACHE)

組み込んでいるライブラリのライセンスは [THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md) にまとめています。

脆弱性を見つけたときの連絡のしかたは [SECURITY.md](SECURITY.md) を見てください。
