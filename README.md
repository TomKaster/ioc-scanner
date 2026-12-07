# IOC Triage Workbench (`ioc-triage`)

Paste an alert, email headers or a log snippet; get every indicator (hashes, IPs, domains,
URLs, emails) extracted and, in later milestones, checked against several free threat-intel
sources at once, with one verdict per indicator, ready to paste into a ticket.

> **Status: pre-alpha.** Indicator extraction, key management, lookups in seven sources,
> verdicts, exports, local file hashing, run history and the desktop GUI work today.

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

### Export

```sh
triage -f alert.txt --format md            # ticket-ready Markdown on stdout
triage -f alert.txt -o ticket.md           # write it to a file; the table still prints
triage -f alert.txt -o iocs.csv            # format from the extension: .md .txt .csv .json
triage -f alert.txt --format txt --no-defang
```

- **md:** a summary line, a table (indicator, type, verdict, top reason, sources answered),
  then each indicator's reasons, notes and links to every source's page.
- **txt:** the same for places that don't render Markdown.
- **csv:** one row per indicator for spreadsheets and SIEM imports. Cells a spreadsheet would
  run as a formula get a leading `'`. Written with a BOM so Excel reads it as UTF-8.
- **json:** the whole run, including every source's raw answer (`--json` is the same).

md and txt **defang** indicators by default (`hxxps://evil[.]com`, `8.8.8[.]8`) so tickets and
chat don't turn them into live links; `--no-defang` turns that off. csv keeps raw values unless
you pass `--defang`; json is always the raw run. `triage` refangs its own output, so an export
can be scanned again.

### Local files

```sh
triage --hash-file invoice.exe                       # hash locally, look up the SHA-256
triage --hash-file a.exe --hash-file b.dll           # several files
triage --hash-file invoice.exe --upload              # offer to upload it if VirusTotal has never seen it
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

### Desktop GUI

```sh
triage-gui        # needs the [gui] extra
```

Paste text (or drop files on the text box to hash them locally) and press **Scan**. Rows fill
in as each source answers; select one to see every source's summary, signals, raw JSON and an
"Open in browser" link. **Copy Markdown** puts the ticket-ready export on the clipboard;
**Save CSV/JSON** write files. The chips under the text box show which sources have a key, the
status bar shows today's VirusTotal quota and the lookups still queued, and **Cancel** stops a
scan (its partial results stay on screen but aren't saved). **Edit > Settings** stores keys in
the keyring and sets the rules file, allowlist file and the full-URL default (in `config.toml`).
For a dropped file VirusTotal hasn't seen, the detail pane offers **Upload to VirusTotal...**
with the same typed `upload` confirmation as the CLI.

### History

```sh
triage history list          # recent scans, newest first
triage history clear         # delete them all (asks first; -y skips the question)
```

Every scan that uses the local database is saved, **including the full text you scanned**, so
you can reopen it later (the GUI's History panel). `--no-cache` scans are not saved. The
lookup cache is separate: clearing history keeps it.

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

## Verdicts

Each indicator gets one verdict, with the reasons behind it and how many of the sources that
apply to it answered:

- **malicious** or **suspicious**: the worst rule that matched decides.
- **no detections**: VirusTotal has seen it, no engine flags it, and no rule matched.
- **unknown**: anything else, including "no source has seen it". The tool never says "clean".

Rules are plain TOML with no code in them. `triage rules` lists the rules in effect;
`triage rules --dump > my-rules.toml` gives you the defaults to edit. Pass your file with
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

## Local data

Lookup answers are cached in a SQLite database so repeat scans are instant and free quotas
last longer (InternetDB answers are kept for 7 days, "not seen" for 1 day; errors are never
cached). It lives in your user data folder:

- Windows: `%LOCALAPPDATA%\ioc-triage\ioc-triage.sqlite3`
- macOS: `~/Library/Application Support/ioc-triage/ioc-triage.sqlite3`
- Linux: `~/.local/share/ioc-triage/ioc-triage.sqlite3`

Set `IOC_TRIAGE_DB` to use another file. The RDAP bootstrap (which registry serves which TLD)
is kept for 24 hours in your user cache folder (`IOC_TRIAGE_CACHE_DIR` overrides it).

**The database holds alert content:** the full text of every saved scan, the indicators you
looked up and the sources' answers. Treat the file as you would the alerts themselves.
`triage history clear` (or **Clear history...** in the GUI) deletes the saved scans and their
text, overwriting the deleted data in the file.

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
