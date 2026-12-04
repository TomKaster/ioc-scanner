# IOC Triage Workbench (`ioc-triage`)

Paste an alert, email headers or a log snippet; get every indicator (hashes, IPs, domains,
URLs, emails) extracted and, in later milestones, checked against several free threat-intel
sources at once, with one verdict per indicator, ready to paste into a ticket.

> **Status: pre-alpha.** Indicator extraction works today. Source lookups, verdicts, exports
> and the desktop GUI are still being built.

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

Extraction refangs common defanging (`hxxp`, `[.]`, `(.)`, `(dot)`, `[@]`, `[at]`, `[:]`),
validates domains against the Public Suffix List (bundled snapshot, no network), drops
private and reserved IPs, and adds derived indicators: an email's domain and a URL's host.

## Development

```sh
uv sync
uv run pytest
uv run ruff check .
```

Tests never make live API calls. Never commit API keys; copy `.env.example` to `.env`.

## License

MIT
