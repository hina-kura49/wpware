# Nightly monitoring on shared hosting

Most WordPress sites run on shared hosting: no root, no agents, but SSH and cron.
That is enough to turn WPware into a lightweight monitor that **mails you only on the night something new appears**.

[日本語](shared-hosting.ja.md)

## 1. Install without root

Use the statically linked build. It runs on old servers whose system libraries are too old for the regular Linux build (`GLIBC_2.xx not found`).

```sh
mkdir -p ~/bin ~/.wpware && cd ~/bin
f=wpware-linux-x86_64-musl.tar.gz; u=https://github.com/hina-kura49/wpware/releases/latest/download
curl -fsSLO "$u/$f" && curl -fsSL "$u/SHA256SUMS" | grep " $f\$" | sha256sum -c - \
  && tar -xzf "$f" wpware && rm "$f"
~/bin/wpware --version
```

`uname -m` tells you whether you need `x86_64` or `aarch64`.

## 2. First run: look at the site once

```sh
~/bin/wpware scan ~/example.com/public_html --show medium
~/bin/wpware db   ~/example.com/public_html
```

The first scan downloads the official checksums into `~/.cache/wpware` (later runs reuse them).
Review what it finds. Anything you have checked and accept can go into an [ignore file](../README.md#ignoring-reviewed-findings).

Then take the baseline that later runs are compared with:

```sh
~/bin/wpware scan ~/example.com/public_html --baseline ~/.wpware/example.json --update-baseline
```

Keep `~/.wpware` **outside** the web root so an attacker who can write to the site cannot rewrite it.

## 3. The nightly script

Save as `~/bin/wpware-nightly.sh` and `chmod 700` it. It prints nothing when all is well, so cron sends no mail.

```sh
#!/bin/sh
# Nightly WPware check. Prints a report only when something needs a look.
SITE="$HOME/example.com/public_html"
STATE="$HOME/.wpware"
WPWARE="$HOME/bin/wpware"

files=$("$WPWARE" scan "$SITE" --baseline "$STATE/example.json" --fail-on medium --show medium 2>&1)
files_code=$?
db=$("$WPWARE" db "$SITE" --fail-on high --show high 2>&1)
db_code=$?

if [ "$files_code" -ne 0 ] || [ "$db_code" -ne 0 ]; then
  printf 'WPware found something on %s\n\n== Files (exit %s) ==\n%s\n\n== Database (exit %s) ==\n%s\n' \
    "$(hostname)" "$files_code" "$files" "$db_code" "$db"
fi
```

- `scan --baseline … --fail-on medium`: new web shells, new or changed PHP outside official releases, and anything medium or worse that was not there at the baseline.
- `db --fail-on high`: injected scripts and payloads in the database, and administrators created in the last 30 days.
- Exit code `1` (an error, such as a wrong path or a database that refuses the connection) is reported too.

## 4. Cron

Register it in your host's cron settings (or `crontab -e`). Cron mails whatever the job prints:

```cron
MAILTO=you@example.com
17 3 * * *  $HOME/bin/wpware-nightly.sh
```

Some control panels have their own "send output by mail" field instead of `MAILTO`.
Pick a minute that is not `0`, so the job does not start with everyone else's.

**Hourly or nightly?** A scan of a typical site takes a few seconds of CPU on several cores. Nightly is enough for most sites; hourly is fine for small sites if your host allows it.

## 5. After you update something

Core and wordpress.org plugin updates match official checksums and stay quiet.
Theme edits and premium plugin updates show up as `baseline.added` / `baseline.modified`. They keep showing up every night until you accept them:

```sh
~/bin/wpware scan ~/example.com/public_html --baseline ~/.wpware/example.json --update-baseline
```

## 6. Keep WPware up to date

Re-run step 1 now and then. New releases add rules and fixes; the baseline format stays compatible within the same major version.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `GLIBC_2.xx not found` | You installed the regular Linux build. Use the `-musl` file from step 1. |
| `cannot query the database` | `wp-config.php` points to a host the shell cannot reach, or reads settings from the environment. Set `WPWARE_DB_PASSWORD`, or use `--config`. |
| Mail every night about the same file | It is not in the baseline. Review it, then run with `--update-baseline` (or add it to the ignore file). |
| No checksums (`--offline` notes) | The server cannot reach wordpress.org. Copy `~/.cache/wpware` from another machine; see [Servers without internet access](../README.md#servers-without-internet-access). |
