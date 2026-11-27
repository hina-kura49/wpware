# Usage demo for the README. Render with:
#
#   WPWARE_BIN=<dir containing the wpware binary> \
#   WPWARE_XDG=<dir whose wpware/ subfolder holds cached checksums> \
#   WPWARE_DEMO=<dir containing ./public_html> \
#   vhs docs/demo-en.tape   (or docs/demo-ja.tape)
#
# ./public_html is a stock WordPress install with harmless, synthetic tampering
# added by hand (no real malware). The font is HackGen Console, which covers Japanese.
Output docs/demo-en.gif

Set Shell "bash"
Set FontSize 16
Set FontFamily "HackGen Console"
Set Width 1300
Set Height 820
Set Padding 24
Set Theme "GitHub Dark"
Set TypingSpeed 45ms
Set WindowBar Colorful
Set WindowBarSize 36

Hide
Type "export PS1='$ ' PATH=$WPWARE_BIN:$PATH XDG_CACHE_HOME=$WPWARE_XDG && cd $WPWARE_DEMO && clear"
Enter
Show

Sleep 600ms
Type "# Scan a WordPress folder. Read-only: nothing is changed and PHP is never executed."
Sleep 400ms
Enter
Type "wpware scan ./public_html --lang en --show critical"
Sleep 500ms
Enter
Sleep 9s

Type "echo $?   # exit code by severity: 4 = critical (handy for cron and CI)"
Sleep 400ms
Enter
Sleep 2500ms

Type "clear"
Enter
Type "# Machine-readable output"
Enter
Type `wpware scan ./public_html --json 2>/dev/null | jq -r '.findings[] | [.severity, .path] | @tsv' | sort -u`
Sleep 400ms
Enter
Sleep 4s

Type "wpware scan ./public_html --sarif -o wpware.sarif   # for GitHub code scanning"
Sleep 400ms
Enter
Sleep 3s
Type "ls -l wpware.sarif"
Enter
Sleep 4s
