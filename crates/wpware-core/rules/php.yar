// WPware rules for PHP web shells and backdoors.
// Written from scratch for WPware from publicly documented techniques.
// License: MIT OR Apache-2.0.
//
// Metadata used by WPware:
//   severity: info | low | medium | high | critical
//   title:    short Japanese title
//   reason:   why this pattern is dangerous (Japanese)
//   title_en / reason_en: the same in English

rule eval_of_decoded_string
{
    meta:
        severity = "critical"
        title = "復号した文字列をそのまま実行"
        reason = "eval / assert などの「文字列をコードとして動かす」関数に、base64_decode・gzinflate・str_rot13 などで戻した文字列が渡っています。中身を隠して動かす、Web シェルの典型的な書き方です。"
        title_en = "Decoded string executed as code"
        reason_en = "A decoded string (base64_decode, gzinflate, str_rot13, ...) is passed to eval, assert or a similar function that runs strings as code. This is the classic way web shells hide what they do."
    strings:
        $run = /\b(eval|assert|create_function)\s*\(\s*@?\s*\(?\s*(base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|hex2bin|strrev|convert_uudecode|rawurldecode|urldecode)\s*\(/ nocase
    condition:
        $run
}

rule preg_replace_eval_modifier
{
    meta:
        severity = "critical"
        title = "preg_replace の /e（置き換え結果をコードとして実行）"
        reason = "preg_replace の /e 修飾子は、置き換えた結果を PHP のコードとして実行します（PHP 7 で廃止）。古い Web シェルが命令を隠すのに使います。"
        title_en = "preg_replace with /e (runs the replacement as code)"
        reason_en = "The /e modifier of preg_replace executes the replacement as PHP code (removed in PHP 7). Old web shells use it to hide commands."
    strings:
        $e = /\bpreg_replace\s*\(\s*['"][\/#~@!|][^'"]{0,200}[\/#~@!|][imsxuADSUXJ]{0,8}e[imsxuADSUXJ]{0,8}['"]\s*,/
    condition:
        $e
}

rule request_to_command
{
    meta:
        severity = "critical"
        title = "外から送られた値で OS のコマンドを実行"
        reason = "$_GET / $_POST / $_REQUEST / $_COOKIE / $_SERVER の値が、system・exec・passthru・shell_exec・popen・proc_open にそのまま渡っています。誰でもサーバーで命令を動かせる状態です。"
        title_en = "Runs OS commands from request data"
        reason_en = "Values from $_GET / $_POST / $_REQUEST / $_COOKIE / $_SERVER go straight into system, exec, passthru, shell_exec, popen or proc_open. Anyone can run commands on the server."
    strings:
        $cmd = /\b(system|exec|passthru|shell_exec|popen|proc_open|pcntl_exec)\s*\(\s*@?\s*(stripslashes\s*\(\s*)?\$_(GET|POST|REQUEST|COOKIE|SERVER)\s*\[/ nocase
    condition:
        $cmd
}

rule request_to_eval
{
    meta:
        severity = "critical"
        title = "外から送られた値をコードとして実行"
        reason = "外から送られた値（$_GET / $_POST / $_REQUEST / $_COOKIE）が、eval・assert・create_function に渡っています。誰でも PHP のコードを動かせる状態です。"
        title_en = "Executes request data as code"
        reason_en = "Values from $_GET / $_POST / $_REQUEST / $_COOKIE go straight into eval, assert or create_function. Anyone can run PHP code on the server."
    strings:
        $ev = /\b(eval|assert|create_function)\s*\(\s*@?\s*(stripslashes\s*\(\s*|base64_decode\s*\(\s*)?\$_(GET|POST|REQUEST|COOKIE)\s*\[/ nocase
    condition:
        $ev
}

rule request_as_function_name
{
    meta:
        severity = "critical"
        title = "外から送られた値を関数名として呼び出し"
        reason = "外から送られた値を関数の名前として呼んでいます（例: $_GET['f']($_GET['a'])）。どんな関数でも呼べてしまう、短い Web シェルの書き方です。"
        title_en = "Calls a function named by request data"
        reason_en = "Request data is used as a function name (e.g. $_GET['f']($_GET['a'])), so any function can be called. A typical tiny web shell."
    strings:
        $direct = /\$_(GET|POST|REQUEST|COOKIE)\s*\[\s*['"]?[\w-]*['"]?\s*\]\s*\(/ nocase
        $cuf = /\bcall_user_func(_array)?\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)\s*\[/ nocase
    condition:
        any of them
}

rule variable_function_from_request
{
    meta:
        severity = "high"
        title = "変数の関数呼び出しに外からの値"
        reason = "外から送られた値を変数に入れ、その変数を関数として呼んでいるように見えます（例: $f = $_POST['x']; $f(...)）。"
        title_en = "Variable function call with request data"
        reason_en = "Request data is stored in a variable that is then called as a function (e.g. $f = $_POST['x']; $f(...))."
    strings:
        $assign = /\$[A-Za-z_]\w*\s*=\s*\$_(GET|POST|REQUEST|COOKIE)\s*\[[^\]]{0,40}\]\s*;/ nocase
        $call = /(^|[;{}\s])\$[A-Za-z_]\w*\s*\(\s*\$/
    condition:
        $assign and $call
}

rule decode_chain
{
    meta:
        severity = "high"
        title = "難読化の重ねがけ"
        reason = "base64_decode・gzinflate・str_rot13 などを 2 段以上重ねています。普通のプラグインではまず使わない、中身を隠すための書き方です。"
        title_en = "Stacked obfuscation"
        reason_en = "Two or more of base64_decode, gzinflate, str_rot13 and friends are nested. Ordinary plugins almost never do this; it is done to hide content."
    strings:
        $chain = /\b(base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|hex2bin)\s*\(\s*(base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|hex2bin)\s*\(/ nocase
    condition:
        $chain
}

rule file_manager_shell
{
    meta:
        severity = "high"
        title = "ファイル操作の Web シェルの特徴"
        reason = "外から送られた値で、ファイルの書き込み・アップロードの移動をしています。サーバーに好きなファイルを置ける作りに見えます。"
        title_en = "File-manager web shell traits"
        reason_en = "Request data controls file writes or where uploaded files are moved, letting anyone place arbitrary files on the server."
    strings:
        $put = /\bfile_put_contents\s*\(\s*\$_(GET|POST|REQUEST)\s*\[/ nocase
        $move = /\bmove_uploaded_file\s*\(\s*\$_FILES\s*\[[^\]]+\]\s*\[\s*['"]tmp_name['"]\s*\]\s*,\s*\$_(GET|POST|REQUEST)\s*\[/ nocase
        $fw = /\bfwrite\s*\(\s*fopen\s*\(\s*\$_(GET|POST|REQUEST)\s*\[/ nocase
    condition:
        any of them
}

rule char_obfuscated_function
{
    meta:
        severity = "medium"
        title = "文字を 1 つずつ組み立てた関数名"
        reason = "chr() や \\x の 16 進表記で、関数名（eval・base64_decode・system など）を 1 文字ずつ組み立てています。検知をすり抜けるための書き方です。"
        title_en = "Function name assembled character by character"
        reason_en = "Function names such as eval, base64_decode or system are built one character at a time with chr() or \\x escapes to evade detection."
    strings:
        // "\x62\x61\x73\x65\x36\x34" = base64 / "\x65\x76\x61\x6c" = eval / "\x73\x79\x73\x74\x65\x6d" = system
        $hex_b64 = "\\x62\\x61\\x73\\x65\\x36\\x34" nocase
        $hex_eval = "\\x65\\x76\\x61\\x6c" nocase
        $hex_sys = "\\x73\\x79\\x73\\x74\\x65\\x6d" nocase
        $chr_run = /(chr\s*\(\s*\d{2,3}\s*\)\s*\.\s*){5,}/ nocase
    condition:
        any of them
}

rule auth_bypass_backdoor
{
    meta:
        severity = "critical"
        title = "WordPress の管理者を勝手に作る・ログインさせる処理"
        reason = "外から送られた値をきっかけに、wp_set_auth_cookie / wp_create_user / wp_insert_user を呼んでいます。合言葉を送るだけで管理者になれる裏口の典型です。"
        title_en = "Logs in or creates admins on request"
        reason_en = "A request value triggers wp_set_auth_cookie, wp_create_user or wp_insert_user. Sending a password-like value is enough to become an administrator: a classic backdoor."
    strings:
        $trigger = /\$_(GET|POST|REQUEST|COOKIE)\s*\[/ nocase
        $login = /\bwp_set_auth_cookie\s*\(/
        $create = /\bwp_(create|insert)_user\s*\(/
        $admin = "administrator"
    condition:
        $trigger and ($login or ($create and $admin)) and filesize < 20KB
}

rule php_in_image
{
    meta:
        severity = "high"
        title = "画像の中に PHP のコード"
        reason = "画像として振る舞うファイルの中に PHP の開始タグがあります。画像に見せかけて置いた Web シェルを、別のファイルから include して動かす手口があります。"
        title_en = "PHP code inside an image"
        reason_en = "A file that looks like an image contains a PHP open tag. Web shells disguised as images are included from other files to run them."
    strings:
        $php = /<\?php[\s\/]/ nocase
        $short = /<\?=\s*\$/
    condition:
        (uint32be(0) == 0x89504E47 or uint16be(0) == 0xFFD8 or uint32be(0) == 0x47494638 or uint32be(0) == 0x00000100)
        and any of them
}

rule known_shell_marker
{
    meta:
        severity = "high"
        title = "よく知られた Web シェルの目印"
        reason = "公開されている解析記事でよく取り上げられる Web シェルの画面の文言や、コマンド実行の入口に典型的な書き方が含まれています。"
        title_en = "Marker of a well-known web shell"
        reason_en = "Contains interface strings or command entry points that public analyses associate with well-known web shells."
    strings:
        $a = "FilesMan" fullword
        $b = /\bsafe_mode\b.{0,80}\bdisable_functions\b.{0,200}\b(uname|php_uname)\b/ nocase
        $c = /\bif\s*\(\s*isset\s*\(\s*\$_(POST|GET|REQUEST)\s*\[\s*['"](cmd|command|exec)['"]\s*\]\s*\)\s*\)/ nocase
    condition:
        any of them
}
