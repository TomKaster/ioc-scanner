# IOC Triage Workbench (`ioc-triage`)

Paste an alert, email headers or a log snippet; get every indicator (hashes, IPs, domains,
URLs, emails) extracted and, in later milestones, checked against several free threat-intel
sources at once, with one verdict per indicator, ready to paste into a ticket.

> **Status: pre-alpha.** Indicator extraction, key management and lookups in seven sources
> work today. Verdicts, exports, local file hashing and the desktop GUI are still being built.

- A personal, open-source tool. **Bring your own free API keys**; you are responsible for
  following each source's terms. It works with **zero keys**: extraction runs fully offline.
- Two front ends over one library: a CLI (`triage`) and a PySide6 desktop app (`triage-gui`,
  optional `[gui]` extra). There is no web UI and no hosted version, so pasted alert text never
  leaves your machine except as the individual lookups you run.

## Install

```sh
uv tool install ioc-triage          # or: pipx install ioc-triage
uv tool install "ioc-triage[gui]"   # with the desktop GUI
```

From a checkout:

```sh
uv sync
uv run triage --version
```

## Usage

```sh
triage extract "beacon to hxxp://evil[.]example[.]com/a?b=1 from 8.8.8[.]8"
triage extract -f alert.txt
triage extract -f alert.txt --json
triage extract -f alert.txt --allow corp.example.com   # drop your own domains (and subdomains)
```

Look indicators up (results print as they arrive; a bare `triage "TEXT"` means
`triage scan "TEXT"`):

```sh
triage "beacon from 8.8.8[.]8 and 1.1.1.1"
triage -f alert.txt --json
triage -f alert.txt --refresh     # ignore cached answers
triage -f alert.txt --no-cache    # don't read or write the local cache
```

To scan text that is exactly a subcommand's name, write `triage scan extract`.

Extraction refangs common defanging (`hxxp`, `[.]`, `(.)`, `(dot)`, `[@]`, `[at]`, `[:]`),
validates domains against the Public Suffix List (bundled snapshot, no network), drops
private and reserved IPs, and adds derived indicators: an email's domain and a URL's host.

## API keys

Every key is optional; sources without one are skipped. Run `triage setup` to go through
each source: it can open the signup page, reads the key without echoing it, and stores it in
your OS keyring (needs the `[keyring]` extra: `uv tool install "ioc-triage[keyring]"`).

```sh
triage setup               # guided, one source at a time
triage config show         # each source, key status (masked) and where it comes from
triage config set-key vt   # or: abuseipdb, abusech (URLhaus + MalwareBazaar), greynoise
triage config delete-key vt
```

Keys are read from, highest priority first: environment variables (`VT_API_KEY`,
`ABUSEIPDB_API_KEY`, `ABUSECH_AUTH_KEY`, `GREYNOISE_API_KEY`), a `.env` file in the current
directory (see `.env.example`), `config.toml` in your user config folder, then the keyring.

URLs are sent to sources without their query string and fragment, which often carry tokens or
email addresses. `--full-urls` (or `full_urls = true` in config.toml) sends them whole.

## Local data

Lookup answers are cached in a SQLite database so repeat scans are instant and free quotas
last longer (InternetDB answers are kept for 7 days, "not seen" for 1 day; errors are never
cached). It lives in your user data folder:

- Windows: `%LOCALAPPDATA%\ioc-triage\ioc-triage.sqlite3`
- macOS: `~/Library/Application Support/ioc-triage/ioc-triage.sqlite3`
- Linux: `~/.local/share/ioc-triage/ioc-triage.sqlite3`

Set `IOC_TRIAGE_DB` to use another file. The RDAP bootstrap (which registry serves which TLD)
is kept for 24 hours in your user cache folder (`IOC_TRIAGE_CACHE_DIR` overrides it). The database holds the indicators you looked up and
the sources' answers; treat it as alert data.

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

## Development

```sh
uv sync
uv run pytest
uv run ruff check .
```

Tests never make live API calls. Never commit API keys; copy `.env.example` to `.env`.

## License

MIT
