# IOC Scanner (`ioc-scanner`)

Paste an alert, email headers or a log snippet; every indicator in it (hashes, IPs, domains,
URLs, emails) is extracted, checked against seven free threat-intel sources at once, and given
one verdict with its reasons, ready to paste into a ticket. A command line tool (`ioc-scanner`) and
a desktop app (`ioc-scanner-gui`) over the same engine.

![The desktop app after a scan](docs/screenshot-light.png)

> **Status: alpha (0.1.0).** Everything described here works; expect rough edges.

- A personal, open-source tool. **Bring your own free API keys**; you are responsible for
  following each source's terms. It works with **zero keys**: extraction runs fully offline,
  and RDAP, Shodan InternetDB and keyless GreyNoise need no key.
- No web UI and no hosted version: pasted alert text stays on your machine, apart from the
  individual lookups you run (see [Threat model](#threat-model)).

## Install

**Windows desktop app:** download `ioc-scanner-gui-<version>-setup.exe` from the
[releases page](https://github.com/TomKaster/ioc-scanner/releases) and run it. It installs for
your user only (no admin rights needed; the first page offers an all-users install instead) and
adds a Start menu entry. The installer isn't code-signed, so Windows SmartScreen may warn
"Windows protected your PC": choose **More info**, then **Run anyway**. The installed app
includes everything it needs, Python included.

**Command line, and the desktop app on macOS and Linux** (needs Python 3.11 or newer). This
project is **not on PyPI** yet, so install it from this repository (`ioc-triage`, this
project's old name, belongs to an unrelated package on PyPI):

```sh
uv tool install "ioc-scanner[gui] @ git+https://github.com/TomKaster/ioc-scanner"
pipx install "ioc-scanner[gui] @ git+https://github.com/TomKaster/ioc-scanner"
```

or from a wheel attached to a release (or built with `uv build --wheel`):

```sh
uv tool install "./ioc_scanner-0.1.0-py3-none-any.whl[gui]"
```

Leave out `[gui]` for the command line only (no Qt). The `gui` extra adds PySide6 (Qt) and
`keyring`; for the command line with keys in the OS keyring, use `[keyring]`.

From a checkout:

```sh
uv sync --extra gui
uv run ioc-scanner --version
uv run ioc-scanner-gui
```

## Usage

```sh
ioc-scanner extract "beacon to hxxp://evil[.]example[.]com/a?b=1 from 8.8.8[.]8"
ioc-scanner extract -f alert.txt
ioc-scanner extract -f alert.txt --json
ioc-scanner extract -f alert.txt --allow corp.example.com   # drop your own domains (and subdomains)
```

Look indicators up (results print as they arrive; a bare `ioc-scanner "TEXT"` means
`ioc-scanner scan "TEXT"`):

```sh
ioc-scanner "beacon from 8.8.8[.]8 and 1.1.1.1"
ioc-scanner -f alert.txt --json
ioc-scanner -f alert.txt --refresh     # ignore cached answers
ioc-scanner -f alert.txt --no-cache    # don't read or write the local cache
```

To scan text that is exactly a subcommand's name, write `ioc-scanner scan extract`.

### Export

```sh
ioc-scanner -f alert.txt --format md            # ticket-ready Markdown on stdout
ioc-scanner -f alert.txt -o ticket.md           # write it to a file; the table still prints
ioc-scanner -f alert.txt -o iocs.csv            # format from the extension: .md .txt .csv .json
ioc-scanner -f alert.txt --format txt --no-defang
```

- **md:** a summary line, a table (indicator, type, verdict, top reason, sources answered),
  then each indicator's reasons, notes and links to every source's page.
- **txt:** the same for places that don't render Markdown.
- **csv:** one row per indicator for spreadsheets and SIEM imports. Cells a spreadsheet would
  run as a formula get a leading `'`. Written with a BOM so Excel reads it as UTF-8.
- **json:** the whole run, including every source's raw answer (`--json` is the same).

md and txt **defang** indicators by default (`hxxps://evil[.]com`, `8.8.8[.]8`) so tickets and
chat don't turn them into live links; `--no-defang` turns that off. csv keeps raw values unless
you pass `--defang`; json is always the raw run. `ioc-scanner` refangs its own output, so an export
can be scanned again.

### Local files

```sh
ioc-scanner --hash-file invoice.exe                       # hash locally, look up the SHA-256
ioc-scanner --hash-file a.exe --hash-file b.dll           # several files
ioc-scanner --hash-file invoice.exe --upload              # offer to upload it if VirusTotal has never seen it
```

`--hash-file` reads the file in 1 MB chunks, prints its MD5, SHA-1 and SHA-256, and looks up
**only the SHA-256**. The file never leaves your machine.

`--upload` (needs a VirusTotal key) is opt-in and asks every time:

- It is offered only for files whose VirusTotal lookup came back **not found**.
- Each file needs you to type `upload`; anything else, or no answer, skips it. There is no
  batch mode and no setting that skips the question.
- **Uploaded files are shared:** paying VirusTotal subscribers can download them. Never upload
  anything that may hold confidential, personal or customer data.
- Files up to 650 MB. Analysis takes a few minutes; scan the hash again afterwards.

Extraction refangs common defanging (`hxxp`, `[.]`, `(.)`, `(dot)`, `[@]`, `[at]`, `[:]`),
validates domains against the Public Suffix List (bundled snapshot, no network), drops
private and reserved IPs, and adds derived indicators: an email's domain and a URL's host.

### Desktop app

```sh
ioc-scanner-gui        # or the Start menu entry from the Windows installer
```

1. Paste alert text into the box at the top, or drop files on it to hash them locally (files
   are never uploaded unless you ask, see below). **Ctrl+Enter** or **Scan** starts.
2. Rows fill in as each source answers, with a coloured verdict and the top reason. The chips
   under the box show which sources are active and which need a key.
3. Select a row: **Overview** lists every reason and note; each source has a tab with its
   summary, signals, the raw JSON and **Open in browser** for that source's own page.
4. **Copy Markdown** puts the ticket-ready, defanged report on the clipboard; **Save CSV...**
   and **Save JSON...** write files.
5. **History** (left) reopens past scans, text included. **Settings** stores API keys in the OS
   keyring and sets the rules file, allowlist and the full-URL default.

The status bar shows the lookups still queued and today's VirusTotal quota. **Cancel** stops a
scan; its partial results stay on screen but aren't saved to history. The app follows your
system's light or dark mode.

For a file you dropped that VirusTotal has never seen, the Overview tab offers **Upload to
VirusTotal...**, with the same warning and typed `upload` confirmation as the CLI.

![Dark mode](docs/screenshot-dark.png)

### History

```sh
ioc-scanner history list          # recent scans, newest first
ioc-scanner history clear         # delete them all (asks first; -y skips the question)
```

Every scan that uses the local database is saved, **including the full text you scanned**, so
you can reopen it later (the GUI's History panel). `--no-cache` scans are not saved. The
lookup cache is separate: clearing history keeps it.

## API keys

Every key is optional; sources without one are skipped. In the desktop app, open
**Settings**, paste each key and **Save**. On the command line, run `ioc-scanner setup` to go through
each source: it can open the signup page, reads the key without echoing it, and stores it in
your OS keyring (needs the `[keyring]` extra: `uv tool install "ioc-scanner[keyring]"`).

```sh
ioc-scanner setup               # guided, one source at a time
ioc-scanner config show         # each source, key status (masked) and where it comes from
ioc-scanner config set-key vt   # or: abuseipdb, abusech (URLhaus + MalwareBazaar), greynoise
ioc-scanner config delete-key vt
```

Keys are read from, highest priority first: environment variables (`VT_API_KEY`,
`ABUSEIPDB_API_KEY`, `ABUSECH_AUTH_KEY`, `GREYNOISE_API_KEY`), a `.env` file in the current
directory (see `.env.example`), `config.toml` in your user config folder, then the keyring.

URLs are sent to sources without their query string and fragment, which often carry tokens or
email addresses. `--full-urls` (or `full_urls = true` in config.toml) sends them whole.

### Getting each free key

| Source | Sign up | Where the key is | Free limits |
|---|---|---|---|
| VirusTotal | [virustotal.com/gui/join-us](https://www.virustotal.com/gui/join-us) | [virustotal.com/gui/my-apikey](https://www.virustotal.com/gui/my-apikey) once signed in | 4 lookups/min, 500/day; non-commercial use only |
| AbuseIPDB | [abuseipdb.com/register](https://www.abuseipdb.com/register) | [abuseipdb.com/account/api](https://www.abuseipdb.com/account/api): **Create Key** | 1,000 IP checks/day |
| abuse.ch (URLhaus and MalwareBazaar) | [auth.abuse.ch](https://auth.abuse.ch/) (sign in with GitHub, Google, X or LinkedIn) | Your account page at auth.abuse.ch: generate an Auth-Key (one key covers both) | fair use |
| GreyNoise Community (optional) | [viz.greynoise.io/signup](https://viz.greynoise.io/signup) (business email only) | Your account settings: API key | 50 lookups/week; works without a key at about 10/day |

Shodan InternetDB and RDAP need no key. Vendors move their menus around; if a path above is
out of date, the key is always somewhere under your account or profile settings.

`config.toml` lives in your user config folder (`IOC_SCANNER_CONFIG` overrides it):
`%LOCALAPPDATA%\ioc-scanner\config.toml` on Windows, `~/Library/Application Support/ioc-scanner/`
on macOS, `~/.config/ioc-scanner/` on Linux. Keys in the keyring are under the service
`ioc-scanner`, one entry per variable name (`VT_API_KEY`, ...).

## Verdicts

Each indicator gets one verdict, with the reasons behind it and how many of the sources that
apply to it answered:

- **malicious** or **suspicious**: the worst rule that matched decides.
- **no detections**: VirusTotal has seen it, no engine flags it, and no rule matched.
- **unknown**: anything else, including "no source has seen it". The tool never says "clean".

Rules are plain TOML with no code in them. `ioc-scanner rules` lists the rules in effect;
`ioc-scanner rules --dump > my-rules.toml` gives you the defaults to edit. Pass your file with
`--rules my-rules.toml` (or set `rules_file` in config.toml): a rule with the same `id`
replaces a default, `enabled = false` turns one off, new ids are added, and
`replace_defaults = true` starts from nothing.

Default rules:

| Id | Source | Condition | Verdict |
|---|---|---|---|
| `vt_malicious` | virustotal | `malicious_count >= 3` | malicious |
| `vt_some_detections` | virustotal | `malicious_count >= 1` | suspicious |
| `vt_suspicious` | virustotal | `suspicious_count >= 2` | suspicious |
| `urlhaus_listed` | urlhaus | `listed == true` | malicious |
| `malwarebazaar_listed` | malwarebazaar | `listed == true` | malicious |
| `abuseipdb_high` | abuseipdb | `confidence >= 75` | malicious |
| `abuseipdb_medium` | abuseipdb | `confidence >= 25` | suspicious |
| `abuseipdb_tor` | abuseipdb | `is_tor == true` | suspicious |
| `young_domain` | rdap then virustotal | `domain_age_days < 30` | suspicious |
| `greynoise_malicious` | greynoise | `classification == "malicious"` | suspicious |
| `greynoise_riot` | greynoise | `riot == true` | info |
| `internetdb_cves` | internetdb | `vuln_count >= 1` | info |

`young_domain` uses RDAP's registration date and falls back to VirusTotal's `creation_date`
for TLDs without RDAP. "info" rules add context and never change the verdict.

### Writing rules

```toml
[[rule]]
id = "abuseipdb_many_reports"     # same id as a default replaces it
source = "abuseipdb"              # or a list tried in order: ["rdap", "virustotal"]
signal = "total_reports"
op = ">="                         # == != > >= < <= contains in
value = 50                        # number, true/false, text, or a list for "in"
verdict = "suspicious"            # malicious | suspicious | info
text = "AbuseIPDB: {value} reports ({distinct_users} reporters)"
types = ["ipv4", "ipv6"]          # optional
# enabled = false                 # optional: turn a rule off

[no_detections]                   # optional: replaces the default policy
require_sources = ["virustotal"]
max_flags = 0
min_engines = 1
```

`text` fills `{value}`, `{source}` and any other signal of the same source. Comparisons never
mix types (`true` is not `1`) and text compares case-insensitively. A typo in a field name is
an error that names the file and the field, before any lookup runs.

Signals each source provides (`ioc-scanner scan --json` shows them for a real scan):

| Source | Signals |
|---|---|
| virustotal | `malicious_count` `suspicious_count` `harmless_count` `undetected_count` `engine_count` `reputation` `tags`; files: `threat_label` `file_name` `file_type` `sha256`; domains: `domain_age_days` `registrar`; IPs: `as_owner` `asn` `country` |
| abuseipdb | `confidence` `total_reports` `distinct_users` `is_whitelisted` `is_tor` `usage_type` `country` `isp` `last_reported_at` |
| urlhaus | `listed` `url_status` `threat` `tags` `blacklists` `payload_count` `url_count` `online_count` `first_seen` `signature` `file_type` |
| malwarebazaar | `listed` `signature` `tags` `file_type` `file_name` `first_seen` `delivery_method` `sha256` |
| rdap | `domain_age_days` `registered_at` `expires_at` `registrar` `status` |
| greynoise | `noise` `riot` `classification` `name` `last_seen` |
| internetdb | `port_count` `ports` `vuln_count` `vulns` `tags` `hostnames` `cpes` |

## Local data

Lookup answers are cached in a SQLite database so repeat scans are instant and free quotas
last longer (InternetDB answers are kept for 7 days, "not seen" for 1 day; errors are never
cached). It lives in your user data folder:

- Windows: `%LOCALAPPDATA%\ioc-scanner\ioc-scanner.sqlite3`
- macOS: `~/Library/Application Support/ioc-scanner/ioc-scanner.sqlite3`
- Linux: `~/.local/share/ioc-scanner/ioc-scanner.sqlite3`

Set `IOC_SCANNER_DB` to use another file. The RDAP bootstrap (which registry serves which TLD)
is kept for 24 hours in your user cache folder (`IOC_SCANNER_CACHE_DIR` overrides it).

**Renamed from ioc-triage.** On its first start, `ioc-scanner` (or the desktop app) moves the
old database, `config.toml` and keyring entries from their `ioc-triage` locations to the new ones.
It never overwrites: anything that already exists under the new name is kept, and the old copy stays
in the old folder with a note. Commands are now `ioc-scanner` and `ioc-scanner-gui`, and
environment variables start `IOC_SCANNER_` (the `IOC_TRIAGE_` names are no longer read).

**The database holds alert content:** the full text of every saved scan, the indicators you
looked up and the sources' answers. Treat the file as you would the alerts themselves.
`ioc-scanner history clear` (or **Clear history...** in the GUI) deletes the saved scans and their
text, overwriting the deleted data in the file.

## Threat model

What this tool protects, and what it doesn't:

- **What leaves your machine:** only the lookups. Each indicator goes to the sources that
  support its type, over HTTPS, with your key. Nothing else from the pasted text is sent, and
  there is no telemetry. URL query strings and fragments are stripped unless you ask for full
  URLs. Derived lookups (an email's domain, a URL's host) are sent too; `--no-derived` stops
  them.
- **What the sources learn:** every indicator you look up, tied to your API key and IP address.
  **VirusTotal adds every queried indicator to its dataset** and its premium users can search
  it, so an indicator from a confidential incident becomes visible to them. Don't look up
  indicators whose existence is itself sensitive. Use the allowlist (`--allow`, or an
  allowlist file) to keep your own domains and IPs from ever being sent.
- **Files:** hashing is local. A file's contents are only sent if you upload it, one file at a
  time, after typing `upload`. Uploaded files can be downloaded by paying VirusTotal
  subscribers.
- **On disk:** API keys are in the OS keyring (or wherever you put them: environment, `.env`,
  `config.toml`). The local database holds the full text of every saved scan and every answer;
  protect it like the alerts themselves, and use `ioc-scanner history clear` when you're done.
- **Untrusted input:** pasted text is only ever parsed by regexes and validators, never run;
  export cells that a spreadsheet would treat as formulas are escaped; Markdown and text
  exports are defanged so they can't become live links. Source answers are parsed as data,
  and the raw JSON is shown as plain text.
- **Not covered:** a compromised machine (malware can read the keyring and the database), and
  the accuracy of the sources themselves. The verdict is a triage aid, not a judgement: the
  tool never says "clean".

## Sources

| Source | Key | Indicators | Terms |
|---|---|---|---|
| VirusTotal | `VT_API_KEY` | hashes, IPs, domains, URLs | Free key: 4/min, 500/day. Non-commercial use only; every lookup is added to VirusTotal's dataset |
| AbuseIPDB | `ABUSEIPDB_API_KEY` | IPv4, IPv6 | Free key: 1,000 checks/day |
| URLhaus | `ABUSECH_AUTH_KEY` | URLs, domains, IPv4, MD5, SHA256 | Fair use; heavy use can bring a block of up to 72h. Commercial use may need a Spamhaus subscription |
| MalwareBazaar | `ABUSECH_AUTH_KEY` | MD5, SHA1, SHA256 | Same key and terms as URLhaus |
| RDAP | none | domains (registration date, registrar) | Per-registry limits. Some TLDs (de, cn, jp, ru, it, es, io, co, ...) have no RDAP: "age unknown" |
| GreyNoise Community | `GREYNOISE_API_KEY` (optional) | IPv4 | About 10 lookups/day without a key; a free key (business email only) gives 50/week |
| Shodan InternetDB | none | IPv4, IPv6 | Free for non-commercial use only |

## Uninstalling

- Windows installer: **Settings > Apps > Installed apps > IOC Scanner > Uninstall**.
- `uv tool uninstall ioc-scanner` or `pipx uninstall ioc-scanner`.

Uninstalling leaves your data, so a reinstall keeps it. To remove it too: run
`ioc-scanner history clear` (or **Clear history...** in the app) first, then delete the
`ioc-scanner` folder in your user data folder (see [Local data](#local-data)), `config.toml`
(see [API keys](#api-keys)), and the keyring entries (`ioc-scanner config delete-key vt` and so on,
or Windows Credential Manager entries named `ioc-scanner`).

## Development

```sh
uv sync --extra gui
uv run pytest            # never makes live API calls
uv run ruff check . && uv run ruff format --check . && uv run mypy
```

Never commit API keys; copy `.env.example` to `.env`. GUI tests run offscreen with pytest-qt.

Building the Windows app and installer (on Windows; the installer step needs
[Inno Setup 6](https://jrsoftware.org/isinfo.php), otherwise only the app folder is built):

```sh
uv sync --group build --extra gui
uv run python packaging/build_windows.py
```

It builds `dist/IOC Scanner/` with PyInstaller, starts the built app offscreen to
check it, then writes `dist/installer/ioc-scanner-gui-<version>-setup.exe`. The
**Windows GUI installer** workflow does the same on GitHub, installs and uninstalls the result,
and on a `v*` tag attaches the installer to the release. `packaging/make_icons.py` renders
the icon from its SVG and `packaging/screenshot.py docs/` the screenshots above.

## License

MIT
