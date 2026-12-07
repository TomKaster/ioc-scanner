# IOC Scanner

Extracts indicators (hashes, IPs, domains, URLs, emails) from alert text, looks them up in free
threat-intel sources, and gives each one a verdict with the reasons behind it. Has a command
line tool (`ioc-scanner`) and a desktop app (`ioc-scanner-gui`).

![The desktop app after a scan](docs/screenshot-light.png)

Version 0.1.1 (alpha). You use your own API keys and follow each source's terms. Without keys,
extraction still works, and RDAP, Shodan InternetDB and GreyNoise (keyless) still run.

## Install

**Windows app:** run `ioc-scanner-gui-<version>-setup.exe` from the
[releases page](https://github.com/TomKaster/ioc-scanner/releases). It installs for the current
user (no admin rights). It isn't code-signed, so SmartScreen may warn: choose **More info**, then
**Run anyway**.

**Command line, or the app on macOS and Linux** (Python 3.11+). Not on PyPI; install from the
repo (`ioc-triage` on PyPI is an unrelated package):

```sh
uv tool install "ioc-scanner[gui] @ git+https://github.com/TomKaster/ioc-scanner"
pipx install "ioc-scanner[gui] @ git+https://github.com/TomKaster/ioc-scanner"
```

Extras: `[gui]` adds the desktop app (PySide6) and keyring support; `[keyring]` adds keyring
support only. With no extra you get the command line, with keys from environment variables or
files.

From a checkout: `uv sync --extra gui`, then `uv run ioc-scanner` or `uv run ioc-scanner-gui`.

## API keys

All keys are optional; a source without its key is skipped.

- Desktop app: **Settings**, paste the key, **Save**.
- Command line: `ioc-scanner setup` walks through each source and stores keys in the OS keyring.

```sh
ioc-scanner config show         # key status per source and where each key comes from
ioc-scanner config set-key vt   # vt, abuseipdb, abusech, greynoise
ioc-scanner config delete-key vt
```

| Source | Sign up | Key location | Free limits |
|---|---|---|---|
| VirusTotal | [virustotal.com/gui/join-us](https://www.virustotal.com/gui/join-us) | [virustotal.com/gui/my-apikey](https://www.virustotal.com/gui/my-apikey) | 4/min, 500/day; non-commercial only |
| AbuseIPDB | [abuseipdb.com/register](https://www.abuseipdb.com/register) | [abuseipdb.com/account/api](https://www.abuseipdb.com/account/api), **Create Key** | 1,000 checks/day |
| abuse.ch (URLhaus, MalwareBazaar) | [auth.abuse.ch](https://auth.abuse.ch/) | Account page, generate an Auth-Key (covers both) | Fair use |
| GreyNoise Community | [viz.greynoise.io/signup](https://viz.greynoise.io/signup) (business email) | Account settings | 50/week; about 10/day with no key |

RDAP and Shodan InternetDB need no key.

Keys are read in this order: environment variables (`VT_API_KEY`, `ABUSEIPDB_API_KEY`,
`ABUSECH_AUTH_KEY`, `GREYNOISE_API_KEY`), `.env` in the current directory (see `.env.example`),
`config.toml`, then the keyring (service `ioc-scanner`).

`config.toml` location (override with `IOC_SCANNER_CONFIG`):

- Windows: `%LOCALAPPDATA%\ioc-scanner\config.toml`
- macOS: `~/Library/Application Support/ioc-scanner/config.toml`
- Linux: `~/.config/ioc-scanner/config.toml`

## Desktop app

1. Paste text into the box, or drop files on it to hash them locally. **Scan** (or Ctrl+Enter).
2. Rows appear as sources answer. The chips under the box show which sources are active.
3. Select a row. **Overview** lists the reasons; each source has a tab with its signals, raw
   JSON and a link to its page.
4. **Copy Markdown**, **Save CSV...** and **Save JSON...** export the results.
5. **History** reopens past scans. **Settings** holds API keys, the rules file, the allowlist
   and the full-URL option.

The status bar shows queued lookups and today's VirusTotal quota. **Cancel** stops a scan
(partial results aren't saved to history). Light or dark follows the system setting.

## Command line

```sh
ioc-scanner "beacon from 8.8.8[.]8 to hxxp://evil[.]example[.]com"   # same as: ioc-scanner scan "..."
ioc-scanner -f alert.txt
ioc-scanner -f alert.txt --refresh       # ignore cached answers
ioc-scanner -f alert.txt --no-cache      # don't read or write the cache or history
ioc-scanner extract -f alert.txt         # extract only, no lookups
ioc-scanner -f alert.txt --allow corp.example.com   # never look up your own domains
```

To scan text that is exactly a subcommand name, use `ioc-scanner scan <text>`.

**Export**

```sh
ioc-scanner -f alert.txt --format md     # Markdown to stdout
ioc-scanner -f alert.txt -o report.md    # format from extension: .md .txt .csv .json
ioc-scanner -f alert.txt --json
```

Markdown and text output are defanged (`8.8.8[.]8`); `--no-defang` turns that off. CSV is raw
unless you pass `--defang`. JSON is the full run, including each source's raw answer.

**Files**

```sh
ioc-scanner --hash-file invoice.exe            # hash locally, look up the SHA-256
ioc-scanner --hash-file invoice.exe --upload   # offer a VirusTotal upload if it's unknown there
```

Files are hashed locally and not sent anywhere. `--upload` needs a VirusTotal key, is only
offered when VirusTotal hasn't seen the file, and asks you to type `upload` for each file.
Uploaded files can be downloaded by paid VirusTotal users, so don't upload anything
confidential. Limit: 650 MB.

**History**

```sh
ioc-scanner history list
ioc-scanner history clear    # -y to skip the prompt
```

Each scan is saved with the full input text. Clearing history doesn't clear the lookup cache.

**Extraction** handles common defanging (`hxxp`, `[.]`, `(.)`, `(dot)`, `[@]`, `[at]`, `[:]`),
checks domains against a bundled Public Suffix List, drops private and reserved IPs, and also
looks up an email's domain and a URL's host (`--no-derived` turns that off).

## Verdicts

- **malicious** / **suspicious**: the most severe matching rule decides.
- **no detections**: VirusTotal knows it, no engine flags it, no rule matched.
- **unknown**: everything else, including "no source has seen it". There is no "clean" verdict.

`ioc-scanner rules` lists the rules in effect. To change them, dump the defaults, edit, and pass
the file with `--rules` (or `rules_file` in config.toml):

```sh
ioc-scanner rules --dump > my-rules.toml
```

A rule with an existing `id` replaces the default, `enabled = false` disables one, new ids are
added, and `replace_defaults = true` drops all defaults.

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
| `young_domain` | rdap, then virustotal | `domain_age_days < 30` | suspicious |
| `greynoise_malicious` | greynoise | `classification == "malicious"` | suspicious |
| `greynoise_riot` | greynoise | `riot == true` | info |
| `internetdb_cves` | internetdb | `vuln_count >= 1` | info |

"info" rules add context without changing the verdict.

Rule format:

```toml
[[rule]]
id = "abuseipdb_many_reports"
source = "abuseipdb"              # or a list tried in order: ["rdap", "virustotal"]
signal = "total_reports"
op = ">="                         # == != > >= < <= contains in
value = 50
verdict = "suspicious"            # malicious | suspicious | info
text = "AbuseIPDB: {value} reports ({distinct_users} reporters)"
types = ["ipv4", "ipv6"]          # optional

[no_detections]                   # optional: replaces the default policy
require_sources = ["virustotal"]
max_flags = 0
min_engines = 1
```

`text` can use `{value}`, `{source}` and any other signal from the same source. Types are never
mixed in comparisons (`true` is not `1`); text comparisons ignore case.

Signals per source (`--json` shows them for a real scan):

| Source | Signals |
|---|---|
| virustotal | `malicious_count` `suspicious_count` `harmless_count` `undetected_count` `engine_count` `reputation` `tags`; files: `threat_label` `file_name` `file_type` `sha256`; domains: `domain_age_days` `registrar`; IPs: `as_owner` `asn` `country` |
| abuseipdb | `confidence` `total_reports` `distinct_users` `is_whitelisted` `is_tor` `usage_type` `country` `isp` `last_reported_at` |
| urlhaus | `listed` `url_status` `threat` `tags` `blacklists` `payload_count` `url_count` `online_count` `first_seen` `signature` `file_type` |
| malwarebazaar | `listed` `signature` `tags` `file_type` `file_name` `first_seen` `delivery_method` `sha256` |
| rdap | `domain_age_days` `registered_at` `expires_at` `registrar` `status` |
| greynoise | `noise` `riot` `classification` `name` `last_seen` |
| internetdb | `port_count` `ports` `vuln_count` `vulns` `tags` `hostnames` `cpes` |

## Sources

| Source | Key | Looks up | Notes |
|---|---|---|---|
| VirusTotal | `VT_API_KEY` | hashes, IPs, domains, URLs | Non-commercial use only. Queried indicators are added to VirusTotal's dataset |
| AbuseIPDB | `ABUSEIPDB_API_KEY` | IPv4, IPv6 | |
| URLhaus | `ABUSECH_AUTH_KEY` | URLs, domains, IPv4, MD5, SHA256 | Heavy use can get a block of up to 72h; commercial use may need a Spamhaus subscription |
| MalwareBazaar | `ABUSECH_AUTH_KEY` | MD5, SHA1, SHA256 | Same terms as URLhaus |
| RDAP | none | domains | Some TLDs (de, cn, jp, ru, it, es, io, co, ...) have no RDAP |
| GreyNoise Community | `GREYNOISE_API_KEY` (optional) | IPv4 | |
| Shodan InternetDB | none | IPv4, IPv6 | Non-commercial use only |

## Privacy and data

- **Sent:** only the indicators, each to the sources that support its type, over HTTPS. No
  telemetry. URL query strings and fragments are removed unless you use `--full-urls` (or
  `full_urls = true` in config.toml).
- **Certificates and proxies:** HTTPS certificates are checked against the operating system's
  trust store, so a company CA used for HTTPS inspection works if the OS trusts it. Proxy
  settings come from `HTTPS_PROXY`/`HTTP_PROXY`, or on Windows the system proxy settings
  (not PAC scripts).
- **What sources see:** each indicator you look up, with your key and IP. VirusTotal adds queried
  indicators to its dataset, where paying users can search them. Don't look up indicators whose
  existence is sensitive, and use the allowlist (`--allow` or an allowlist file) for your own
  domains and IPs.
- **Stored locally:** a SQLite database with the lookup cache and history, including the full
  text of every saved scan. `ioc-scanner history clear` deletes the scans and overwrites them in
  the file.

Database location (override with `IOC_SCANNER_DB`):

- Windows: `%LOCALAPPDATA%\ioc-scanner\ioc-scanner.sqlite3`
- macOS: `~/Library/Application Support/ioc-scanner/ioc-scanner.sqlite3`
- Linux: `~/.local/share/ioc-scanner/ioc-scanner.sqlite3`

The RDAP bootstrap file is cached in the user cache folder (override with
`IOC_SCANNER_CACHE_DIR`).

**Upgrading from ioc-triage** (the old name): on first start, the old database, `config.toml`
and keyring entries are moved to the new locations. Nothing is overwritten; anything left behind
stays in the old folder with a note. Environment variables are now `IOC_SCANNER_*`.

## Uninstalling

- Windows: **Settings > Apps > Installed apps > IOC Scanner > Uninstall**.
- `uv tool uninstall ioc-scanner` or `pipx uninstall ioc-scanner`.

This leaves your data in place. To remove it, delete the `ioc-scanner` data and config folders
listed above and the keyring entries (`ioc-scanner config delete-key ...`, or the `ioc-scanner`
entries in Windows Credential Manager).

## Development

```sh
uv sync --extra gui
uv run pytest                # no live API calls
uv run ruff check . && uv run ruff format --check . && uv run mypy
```

Copy `.env.example` to `.env` for local keys; never commit it.

Windows build (needs [Inno Setup 6](https://jrsoftware.org/isinfo.php) for the installer step):

```sh
uv sync --group build --extra gui
uv run python packaging/build_windows.py
```

Output: `dist/IOC Scanner/` and `dist/installer/ioc-scanner-gui-<version>-setup.exe`. The
"Windows GUI installer" workflow builds and tests the same on GitHub and attaches the installer
to a release on `v*` tags. `packaging/make_icons.py` renders the icon; `packaging/screenshot.py
docs/` regenerates the screenshots.

## License

MIT
