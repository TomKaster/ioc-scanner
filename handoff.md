# IOC Scanner (formerly IOC Triage Workbench): Handoff

_Last updated: 2026-12-07. This file is the source of truth for new sessions. Read all of it before writing code._

> **Renamed 2026-12-07 (decision 9):** the project is now **IOC Scanner**: distribution `ioc-scanner`, import package `ioc_scanner`, commands `ioc-scanner` and `ioc-scanner-gui`, env vars `IOC_SCANNER_*`, keyring service `ioc-scanner`, repo `TomKaster/ioc-scanner`. Sections written before the rename keep the old names (`ioc_triage`, `triage`, `triage-gui`, `IOC_TRIAGE_*`) as history; read them as the new names.

## Status
- **M0, M1 and M2 are done (2026-12-04)**, committed and pushed to https://github.com/TomKaster/ioc-triage (now `ioc-scanner`; it replaced an earlier `IOC-Scanner` repo); CI passes.
- **M3 to M7 are done (2026-12-04)**, built in one go at the user's request, approved, pushed to origin/main and green in CI on all 7 jobs. `uv run pytest` passes (510 tests, also with `-W error`); ruff and mypy are clean.
- **M8 is done (2026-12-07)**, approved, pushed to origin/main and green in CI on all 7 jobs (the first push failed on Python 3.11 only: `"x" in SomeEnum` raises TypeError there, so `history.py` checks against a set of values; don't use string-in-Enum checks). Desktop GUI (`triage-gui`) plus run history (migration 2, `triage history list|clear`). `uv run pytest` passes (551 tests, also with `-W error`); ruff and mypy are clean. CI now installs Qt's system libraries on Linux. Not done yet: the user's manual check of `triage-gui` with real lookups on Windows (the window was only checked with scripted fake sources).
- **M9 is done (2026-12-07)**, approved, pushed to origin/main (commit b5addcb) and green in CI on all 10 jobs (7 test jobs plus the 3 new `install` jobs; macOS needed one re-run for the runner shortage). The "Windows GUI installer" workflow passed too: it compiled the Inno Setup installer, installed it silently, smoke-tested the installed app and uninstalled it. Release polish, a restyled GUI, a Windows installer, and the rename to **IOC Scanner** (see "What M9 built"); version is **0.1.0**. `uv run pytest` passes (561 tests, also with `-W error`); ruff and mypy are clean. The PyInstaller app (`dist/IOC Scanner/IOC Scanner.exe`) was rebuilt after the rename and smoke-tested locally (84 MB, WinVaultKeyring found). **Not verified yet:** the user's own manual run of the installer and the GUI with real lookups, and the legacy-data migration against a real old install (none exists on this machine; it is covered by tests only).
- **PyPI:** `ioc-triage` is taken on PyPI by an unrelated package; `ioc-scanner` was free when checked (2026-12-07, HTTP 404 from the PyPI JSON API). Nothing is published; the README installs from the Git repo or a wheel.
- **Wording pass (2026-12-07), approved and pushed:** the user asked for plain, non-promotional wording. GUI subtitle is now "Paste an alert, hash, IP, domain or URL, or drop in a file." (was a slogan), the empty-state hint and the pyproject description are plainer, and the README was rewritten shorter and factual (one screenshot; same setup, usage, rules and privacy facts). Screenshots regenerated; 561 tests, ruff and mypy pass.
- **Repo renamed (2026-12-07)** to https://github.com/TomKaster/ioc-scanner (private; GitHub redirects the old `ioc-triage` URL); `origin` points at the new URL.
- **v0.1.0 released (2026-12-07)** at the user's request: tag `v0.1.0` on 6cacf23; the "Windows GUI installer" workflow built and tested the installer and attached `ioc-scanner-gui-0.1.0-setup.exe` (32 MB) to https://github.com/TomKaster/ioc-scanner/releases/tag/v0.1.0 (generated notes; the repo is private, so only people with access can download it).
- **0.1.1 (2026-12-07), approved, pushed and tagged v0.1.1.** On the user's company network the installed 0.1.0 failed every lookup with `SSL: CERTIFICATE_VERIFY_FAILED` (HTTPS inspection with a company CA; httpx used certifi's bundle). Fix: `scan.ssl_context()` returns a `truststore.SSLContext`, passed as `verify=` in `http_client()`, so certificates are checked against the OS store (new dependency `truststore>=0.10`). The GUI smoke test now reports `tls` and `build_windows.py` fails unless it is `truststore._api`. Proxies: httpx already reads `HTTPS_PROXY` and, on Windows, the registry proxy settings via `urllib.request.getproxies()` (not PAC). `uv run pytest` passes (563 tests, `-W error`); ruff and mypy clean; frozen app rebuilt and smoke-tested; one real HTTPS request through `http_client()` on this machine succeeded. Not verified: the user's company network (needs the 0.1.1 installer). Version is 0.1.1.
- **Repo moving to the user's org GitLab** (imported 2026-12-07). The GitLab import didn't bring the installer over; the user attached `ioc-scanner-gui-0.1.0-setup.exe` to a GitLab release by drag-and-drop (a token upload to the generic package registry didn't work for them). `origin` still points at GitHub, and installers are still built by the GitHub `build-gui.yml` workflow. Auto-updater: on hold until the user decides where repos live (they asked; design discussed: signed SHA-256 manifest, host-neutral URL).
- **Next step:** the user's own check of the installed app with real keys and lookups; then the stretch items. Still open (ask first): the opt-in live tests (`pytest -m live`). Ask before any new tag.
- Machine: Windows 11, Python 3.12.3. `uv` 0.13.13 was installed with `pip install --user uv` into `%APPDATA%\Python\Python312\Scripts`, which is **not on PATH**. Either add it, or run `python -m uv ...`. `pipx` is still not installed. `uv tool install .` was checked in an isolated tool dir and works.

### What M0/M1 built
- **M0:** `pyproject.toml` (hatchling, src layout, version from `src/ioc_triage/__init__.py`, scripts `triage` and `triage-gui`, extras `gui` and `keyring`, a `dev` dependency group, ruff/pytest/mypy config), `uv.lock`, MIT `LICENSE`, `.gitignore` (ignores `.env*` except `.env.example`), `.env.example`, a README stub, and `.github/workflows/ci.yml` (Linux and Windows × Python 3.11 to 3.13, plus macOS on 3.13 only, because macOS runners queue for a long time and cost about 10× the Actions minutes on a private repo; a newer push cancels a superseded run. Steps: `uv sync --locked`, ruff, format check, mypy, pytest, `triage --version`). CI passes on GitHub. Its actions are `actions/checkout@v7` and `astral-sh/setup-uv@v10.4.2`, both on Node 24. If a macOS job fails after 15 minutes with "The job was not acquired by Runner", that is GitHub's macOS runner shortage, not a test failure; re-run it with `gh run rerun <id> --failed`.
- `triage-gui` was a stub until M8 (see "What M8 built").
- **M1:** `models.py` (`IndicatorType`, a frozen `Indicator` with `type`/`value`/`original`/`derived_from`), and `extract/`:
  - `refang.py`: `hxxp(s)`, `fxp`, `[.]`/`(.)`/`{.}`, `[dot]`, `[@]`/`[at]`, `[:]`, `[://]`, `[/]`, `\.`. `refang_with_map` maps every output character back to the original, so `original` is the text exactly as written.
  - `patterns.py`: loose candidate regexes, plus `strip_trailing`, which trims trailing punctuation and closing brackets with no matching opener.
  - `extractor.py`: `extract(text, allowlist=..., derived=True)` and `Allowlist`.
    - Order: URLs, emails, IPv6, IPv4, hashes, domains. Each accepted span is blanked, so a domain, hash or filename inside a URL or an email is never reported as a direct indicator.
    - IPs must be `is_global` and not multicast. IPv4-mapped IPv6 becomes IPv4. IPv6 zone ids are dropped from `value`.
    - Domains are IDNA-encoded and must have a registrable domain under an ICANN suffix in tldextract's bundled snapshot. `suffix_list_urls=()` and `cache_dir=None` mean no network access and no cache writes.
    - Derived indicators come after direct ones, and a direct indicator wins a dedupe. The first `original` is kept.
- **CLI:** `triage extract TEXT | -f FILE | -f - | stdin`, with `--json`, `--allow/-a` (repeatable: domain suffix, IP or CIDR), `--allowlist FILE` and `--no-derived`. Files with a UTF-16 BOM (what PowerShell `>` writes) are decoded. `--json` uses `ensure_ascii` so it is safe on any Windows code page. Table cells are `rich.text.Text`, so `[at]` is not read as Rich markup.
- **Tests:** `tests/conftest.py` blocks every socket connection in all tests (autouse); since M2 it lets through literal loopback addresses only (see the M2 decisions). Also `test_refang.py`, `test_extract.py` and `test_cli.py`.

### What M2 built
- **`models.py`:** `SourceStatus` (ok, not_found, skipped_no_key, unsupported, rate_limited, quota_exhausted, error), frozen `Signal(source, name, value)` where `value` is bool/int/float/str/list[int]/list[str], and `SourceResult` (plan fields plus a `signal(name)` helper). `Reason`, `Verdict` and `Run` are left for M5, where they are first used.
- **`sources/base.py`:** the `Source` ABC as planned, plus `display_name`, `concurrency` (workers per source, default 4), `link(ind)`, `not_found_result(ind)` and a `_get_json` helper. `RawResponse(status_code, data)` is what `fetch` returns and what the cache stores. Typed errors: `AuthError`, `NotFound` (carries the raw 404 body), `RateLimited(retry_after)`, `QuotaExhausted`, `Transient`, `BadInput`. `raise_for_status` maps 401/403, 404, 429 (with `Retry-After` in seconds or as an HTTP date), 5xx, other 4xx, and a 2xx body that isn't JSON (Transient). Timeouts and connection errors are Transient.
- **`sources/registry.py`:** `BUILTIN_SOURCES`, entry-point group `ioc_triage.sources` (a broken plugin, a non-`Source` object or a name clash is logged and skipped; built-ins win), `available_sources()` and `build_sources(client, keys)`.
- **`sources/internetdb.py`:** IPv4 and IPv6 (IPv6 checked live: it works). Signals `port_count`, `ports` (sorted, deduped), `vuln_count`, `vulns`, `tags`, `hostnames`, `cpes`. One-line summary; link to `https://www.shodan.io/host/{ip}`. Rate 60/min with a burst of 3 (no published limit). TTL: hit 7 days, not_found 1 day.
- **`storage.py`:** `Database` holds one `sqlite3` connection (autocommit, explicit `BEGIN`, `check_same_thread=False` behind an `RLock`), WAL, `busy_timeout`. `schema_version` holds one row; `MIGRATIONS` is an append-only tuple, each applied in its own `BEGIN IMMEDIATE` transaction and re-checked inside it, so two processes can open a new DB at once. A DB from a newer version raises `SchemaTooNewError`. Migration 1 creates `cache` and `quota`. Default path: `platformdirs.user_data_dir("ioc-triage", appauthor=False)/ioc-triage.sqlite3` (on this machine `%LOCALAPPDATA%\ioc-triage\ioc-triage.sqlite3`); `IOC_TRIAGE_DB` overrides it.
- **`engine/cache.py`:** async `Cache` (SQLite work in `asyncio.to_thread`) with an injectable clock. Stores the `RawResponse`, not the parsed result, so a hit is parsed again. Only ok and not_found are cacheable (`put` raises otherwise). Timestamps are fixed-width UTC ISO text, so SQL string comparison is time comparison. An unreadable row is a miss. Quota: `try_consume_quota(source, limit)` is an atomic `BEGIN IMMEDIATE` read-and-increment per UTC day, plus `quota_used` and `mark_quota_exhausted`.
- **`engine/ratelimit.py`:** `TokenBucket(rate, capacity)` and `TokenBucket.per_minute(n, burst)` with injectable clock and sleep. Waiters are served in order (the lock is held while waiting). `block_for(seconds)` pauses the bucket for `Retry-After` and restarts it empty. `UnlimitedBucket` for sources with no per-minute limit. `backoff_delay(attempt)`: exponential with equal jitter, base 1 s, cap 30 s.
- **`engine/runner.py`:** `Runner(sources, cache, read_cache=True, max_retries=3, ...)`. `run(indicators)` is an async iterator yielding one `SourceResult` per (indicator, supporting source) pair in completion order; `collect()` and `Runner.plan()` (the count) are helpers. Per source: one ordered queue (direct indicators, then derived) and `concurrency` workers. Per lookup: cache, bucket, daily quota, fetch, parse, store. Retries: Transient up to `max_retries` with backoff; RateLimited waits `Retry-After` (or backoff) by pausing that source's bucket, and gives up as `rate_limited` if the wait is over 120 s or retries run out. `AuthError` and `QuotaExhausted` stop the source: the rest of its lookups get `error`/`quota_exhausted` with no requests. `BadInput` is an error with no retry. A parser exception becomes an `error` result; the iterator never raises. Closing the iterator early cancels the workers.
- **CLI:** `triage scan TEXT | -f FILE | stdin` with `--json`, `--allow`, `--allowlist`, `--no-derived`, `--refresh` (skip cache reads, still write) and `--no-cache` (no DB at all). It prints a header (indicators, lookups, sources, and indicator types no source covers yet), then one line per result as it arrives under a transient progress bar, then a count line (statuses in a fixed order, not arrival order) with how many came from the cache. **Routing:** `DefaultCommandGroup` (a `TyperGroup` subclass) puts `scan` in front when the first argument is neither a subcommand nor `--help`/`--version`/`-V`, so `triage "text"` and `triage -f file` work and `triage` alone still shows help. `extract` now shares its options with `scan`.
- **Tests (91 new):** `test_cache.py` (storage, migrations, rollback, newer schema, TTL expiry with a fake clock, quota across connections and UTC midnight), `test_ratelimit.py` (fake clock), `test_runner.py` (scripted fake sources: streaming, ordering, retries, auth/quota stop, cache, re-parse, plus InternetDB end to end with respx), `test_sources_internetdb.py` (fixtures and respx), `test_sources_base.py` (Retry-After, plugin loading, the network guard), and scan tests in `test_cli.py`. Fixtures in `tests/fixtures/internetdb/` were recorded live on 2026-12-04 (8.8.8.8, 185.199.108.153, 2001:4860:4860::8888, and a 404). No recorded IP had CVEs, so the vulns test uses a hand-built body with the same shape.
- **Dependencies added:** `httpx>=0.27`, `platformdirs>=4`.

### What M3 built
- **API docs re-checked on 2026-12-04** (VT upload, analysis, file and domain objects, errors; MalwareBazaar and URLhaus). Corrections to the facts table: VT's 429 quota code is **`QuotaExceededError`** (covers the minute, daily and monthly quotas alike); `POST /files` takes multipart field `file` and is for files up to 32 MB, `GET /files/upload_url` returns `{"data": "<url>"}` for files up to 650 MB, each URL works once; `POST /files` returns `data.type == "analysis"` and `data.id`; analysis `attributes.status` is `queued`/`in-progress`/`completed`. MalwareBazaar `get_info` says it takes "SHA256, MD5 or SHA1", although its `illegal_hash` text only mentions SHA256; its success value is not named in the docs. URLhaus uses `firstseen` (no underscore); its payload endpoint takes `md5_hash` or `sha256_hash`.
- **`config.py`:** `Settings` (pydantic-settings) with layered sources, highest first: env, `.env` in the current directory, `config.toml` in `platformdirs.user_config_dir` (`IOC_TRIAGE_CONFIG` overrides the path), then the OS keyring (service `ioc-triage`, username = the env var name). Empty values are ignored (so a copied `.env.example` is harmless). Fields: the four keys plus `rules_file`/`allowlist_file`/`full_urls` (env `IOC_TRIAGE_RULES`, `IOC_TRIAGE_ALLOWLIST`, `IOC_TRIAGE_FULL_URLS`). `KEYS` lists each key's aliases, signup URL and note. `key_origins()` reports where each key came from; `mask()` shows `****` plus the last 4 characters. A missing or broken keyring backend is treated as "no key".
- **`config_cli.py`:** `triage config show` (sources, masked key status, origin, VT quota used today, file paths), `config set-key NAME` (hidden prompt, or one line from stdin), `config delete-key NAME`, and `triage setup` (per key: keep or replace an existing one, offer to open the signup page, hidden prompt, store in the keyring; without keyring it prints the env var names and exits 1).
- **Sources:** `Source.__init__` takes `options: SourceOptions` (`full_urls`). `query_value(ind)` is what gets sent and what the cache is keyed on: URLs lose query and fragment unless `full_urls` (decision 5). `SourceResult.queried_as` records it and the CLI prints "(queried as stripped URL)". `build_sources(client, keys, options=...)`.
- **`sources/virustotal.py`:** all four object types, `x-apikey`, URL id = unpadded urlsafe base64. Rate 4/min (burst 1, concurrency 1) and 500/day through the SQLite quota. Errors mapped by `error.code`. Signals: `malicious_count`, `suspicious_count`, `harmless_count`, `undetected_count`, `engine_count`, `reputation`, `tags`; files add `threat_label`, `file_name`, `file_type`, `sha256`; domains add `domain_age_days` (from `creation_date`, the RDAP fallback) and `registrar`; IPs add `as_owner`, `asn`, `country`. Summary like "7/92 engines flag as malicious, 2 suspicious".
- **CLI scan:** reads settings (keys, allowlist file, `full_urls`) and has `--full-urls`. Sources without a key are named once in the header ("Skipped (no API key): VirusTotal. Run `triage setup`") instead of one row per indicator; they are still in `--json`.
- **Tests (now 331):** `test_config.py` (layering, origins, masking, every command), `test_sources_virustotal.py`. `conftest.py` is now hermetic: each test runs in an empty temp dir with no key env vars, a non-existent config path, a temp DB and an in-memory `FakeKeyring`; a shared `cache` fixture. VT fixtures in `tests/fixtures/virustotal/` are **hand-built from the documented shapes** (recording needs a real key); its README says so.
- **Dependencies:** `pydantic-settings>=2.4` (brings `python-dotenv`); `keyring` joins the dev group.

### What M9 built
- **Look (gui/theme.py, gui/delegates.py):** light and dark themes following the system setting (re-applied live on `colorSchemeChanged`), Fusion style with a matching palette and one style sheet (cards, primary/flat/danger buttons, pill chips, tabs, thin scrollbars). Verdicts are painted pills (`VerdictDelegate`; the model now exposes `LEVEL_ROLE`/`CHECKING_ROLE` and shows "Malicious", "No detections", "Checking..."). Main window: header with icon, title, History and Settings buttons; input card (monospace paste box, + Add files, Send full URLs, Cancel, Scan; Ctrl+Enter scans); source chips with a status dot; results card with tally pills and an empty state; detail card with a header (indicator, type pill, verdict pill), coloured reason bullets and notes; status-bar progress bar; Help > About. `refresh_theme()` redraws theme-coloured widgets.
- **Icon:** `gui/assets/icon.svg` (shield and magnifier) rendered by `packaging/make_icons.py` to `gui/assets/icon.png` (window icon, package data) and `packaging/windows/ioc-scanner.ico` (16 to 256 px, PNG entries, written by hand; no Pillow).
- **`triage-gui --version` and `--smoke-test OUT.json`** (hidden): builds the window, writes version, Qt, keyring backend, sources, rule count and icon status to a file (a windowed .exe has no console). The gui extra now also pulls in `keyring`.
- **Windows build:** `packaging/pyinstaller/ioc-scanner-gui.spec` (one-folder, windowed, version resource, icon; excludes unused Qt modules, `opengl32sw.dll`, Qt translations and the mypy plugin pydantic drags in; copies keyring metadata so its backends load). `packaging/build_windows.py`: version info, PyInstaller, smoke test of the built exe in a temp data folder (fails on a missing keyring backend, rules or icon), then ISCC if found. `packaging/windows/ioc-scanner.iss`: per-user install by default (`PrivilegesRequired=lowest`, all-users offered), x64, Windows 10+, MIT licence page, Start menu entry, optional desktop icon, launch after install; uninstall leaves user data. New dependency group `build` (pyinstaller).
- **CI:** `ci.yml` gains an `install` job on Linux, Windows and macOS: builds the wheel, `uv tool install "./wheel[gui]"` and `pipx install "./wheel[gui]"`, runs `triage --version`, `triage extract`, `triage-gui --version` and `--smoke-test` offscreen. New `build-gui.yml` (workflow_dispatch, `v*` tags, PRs touching packaging): builds on windows-latest (installs Inno Setup with choco if missing), silent per-user install, smoke-tests the installed exe, uninstalls, uploads the installer artifact; on a tag a `release` job attaches it to the GitHub release.
- **README:** screenshots (`docs/`, made by `packaging/screenshot.py` with scripted sources), install (installer, SmartScreen note, git/wheel installs), desktop app walkthrough, per-source key signup table, config.toml locations, rule-writing guide and signal reference per source, threat model, uninstalling and data removal, building the installer. `pyproject`: version 0.1.0, Alpha, more classifiers, project URLs.
- **Tests (now 561):** theme apply/icon, empty state and refresh, delegate painting, `--version` and smoke test; display-text tests updated; `test_migrate.py` for the legacy-data move.
- **Rename to IOC Scanner** (decision 9): `src/ioc_triage` became `src/ioc_scanner`; scripts `ioc-scanner` and `ioc-scanner-gui`; Typer name, window title, About text, User-Agent (`ioc-scanner/<ver>`), source entry-point group `ioc_scanner.sources`, env vars `IOC_SCANNER_DB|CONFIG|CACHE_DIR|RULES|ALLOWLIST|FULL_URLS`, data/config folder and DB file `ioc-scanner[.sqlite3]`, keyring service `ioc-scanner`; export summary line now starts "IOC Scanner:". Packaging files are `ioc-scanner-gui.spec`, `ioc-scanner.iss`, `ioc-scanner.ico`; the built app is `IOC Scanner.exe` and the installer `ioc-scanner-gui-<ver>-setup.exe`. The Inno Setup `AppId` GUID is unchanged.
- **`migrate.py`:** `migrate_legacy()` runs at every CLI start (Typer callback, one stderr line if anything moved) and GUI start (status-bar message; not in `--smoke-test`). If an old `ioc-triage` data/config folder exists without a `MOVED-TO-ioc-scanner.txt` note, it moves the DB (+ -wal/-shm) and `config.toml` to the new default paths, and keyring entries from service `ioc-triage` to `ioc-scanner`. Never overwrites; an old key is deleted only once the new service holds the same value. Skips (and retries later) a file whose `IOC_SCANNER_DB`/`IOC_SCANNER_CONFIG` override is set. Then removes the old folder if empty, else leaves the note. Failures are reported, never raised. The lookup cache is not moved. `IOC_TRIAGE_*` env vars are no longer read. Tests point `migrate.legacy_dirs` at temp folders (conftest), so they never touch real old folders.

### Decisions made while building M9 (no need to revisit unless the user asks)
- **Tone:** README, UI text and descriptions stay plain and factual. No slogans or promotional phrasing (the user rejected "Every indicator, every source, one verdict").
- **Inno Setup** for the installer (free, the usual choice for PyInstaller apps), **per-user by default** so no admin prompt; **one-folder** PyInstaller build (faster start than one-file). Unsigned: the README explains the SmartScreen prompt. Windows only; macOS and Linux use uv/pipx with the gui extra.
- **The installer is compiled in GitHub Actions**, not locally (Inno Setup isn't installed here). A `v*` tag publishes a GitHub release with it.
- **Follow the system light/dark setting**; no theme option in Settings.
- **Version 0.1.0** for the first release.
- **Full rename rather than a PyPI-only name**: the user chose "Everything" (package, commands, folders, keyring, title, installer, repo), with a one-time migration so existing data and keys carry over. No compatibility aliases for the old `triage` commands or `IOC_TRIAGE_*` variables.

### What M8 built
- **Dependencies:** the `gui` extra is now **`PySide6-Essentials>=6.6`** (QtCore/QtGui/QtWidgets only; full `PySide6` pulls in WebEngine, hundreds of MB more). The dev group adds `pyside6-essentials` and `pytest-qt`, so GUI tests run everywhere. `tests/conftest.py` sets `QT_QPA_PLATFORM=offscreen`. CI's Linux jobs `apt-get install` libegl1, libgl1, libxkbcommon0, libfontconfig1, libdbus-1-3, libglib2.0-0t64 first.
- **Run history (decision 7):** migration 2 adds `runs(id, created_at, input_sha256, input_text, indicator_count, summary_json)` and `run_items(run_id → runs ON DELETE CASCADE, position, ioc_type, value, verdict, reasons_json)`. `history.py`: `History.record(run, input_text, names)`, `list(limit)` (newest first, with a per-verdict tally and a one-line preview), `count()`, `load(id)` → `StoredRun(run, names, input_text)`, `delete(id)`, `clear()`. `summary_json` is a versioned snapshot (`names`, `tally`, the whole `Run`) **without the raw responses**; `load` puts each raw response back from the cache while the cache still has it (the GUI says so when it doesn't). `clear()` deletes with `PRAGMA secure_delete` and then `wal_checkpoint(TRUNCATE)`, and a test checks the text is gone from the file bytes.
- **CLI:** every `scan` that uses the database and finds indicators is recorded (`--no-cache` scans are not). Hashed files are stored as `[file] NAME sha256=...` lines, never their contents. New `triage history list [-n N]` and `triage history clear [-y]` (asks first; exit 1 if declined; the cache is kept). `history` is a subcommand, so scanning the literal word needs `triage scan history`.
- **`scan.py`** (shared by CLI and GUI): `http_client()`, `make_run()`, `file_indicator()`, `merge_file_indicators()`, `history_input()`, `UPLOAD_WORD`, and `upload_file(fh, key, cache, on_wait=, sleep=)` (the M7 upload logic moved out of `cli.py`; the CLI wraps it). `Runner.run` is now typed `AsyncGenerator`. `Cache.quota_used_now()` is a sync read for the status bar. `config.save_config_values()` writes `rules_file`/`allowlist_file`/`full_urls` to `config.toml`, keeps other top-level values, and refuses (`ConfigWriteError`) files with tables/arrays or that don't parse, rather than lose content.
- **GUI (`gui/`):**
  - `worker.py`: `ScanThread(QThread)` runs `asyncio.run` on its own loop: hashes dropped files, extracts (allowlist from settings), emits `planned(ScanPlan)` (indicators, names, expected lookups per indicator, file hashes), `result(SourceResult)` per answer and `done(ScanOutcome)`; saves the run to history. `cancel()` is thread-safe (`call_soon_threadsafe` on the consumer task; the stream is closed with `aclosing`, which cancels the runner's workers). Sources come from an injectable `sources_factory(client)` (tests use scripted fakes). `UploadThread` wraps `upload_file`.
  - `results_model.py`: `ResultsModel(QAbstractTableModel)`, columns Indicator, Type, Verdict, Top reason, Sources. Each result re-scores only its indicator. While lookups are pending: "checking..." (unless a reason already matched) and "1/2 (1 pending)". Verdict colours match the CLI. Top reason falls back to the exports' notes ("no rule matched", "no API key for ...", errors).
  - `detail_pane.py`: an Overview tab (value, as written, derived from, verdict, reasons, notes, and the upload button when allowed) and one tab per source (status, summary, signals, "Open in browser", raw JSON). The selected source tab stays selected when moving between rows.
  - `main_window.py`: paste box that takes dropped local files (hashed, never uploaded), Add/Clear files, "Send full URLs" toggle, Scan/Cancel, source chips ("VirusTotal ✓", "AbuseIPDB: no key", "GreyNoise ✓ (keyless)"), Copy Markdown / Save CSV / Save JSON, History dock, status bar with VirusTotal quota today and queued lookups, Edit > Settings.
  - `history_panel.py`: list of saved scans (local time, count, tally; preview as tooltip), Open/double-click loads a run (table, details, and the original text back in the paste box), "Clear history..." asks first.
  - `settings_dialog.py`: per key a password field (shows masked value and origin), Remove (keyring only), Get a key; rules/allowlist file pickers; full-URL default. Paths are checked before anything is saved. Keys only ever go to the keyring.
  - `upload_dialog.py`: the decision-4 warning; Upload is enabled only for the exact word `upload` (case-sensitive, spaces trimmed).
- **Tests (now 551):** `test_history.py` (migration from a v1 DB, record/list/load, raw from cache and expiry, damaged rows, cascade, secure clear, CLI recording and `history` commands), `test_gui.py` (model, worker flow, cancel before and during a scan, unreadable file, main window end to end with clipboard and exports, history load and clear, rules/allowlist from settings, upload gating and dialog, settings dialog, chips, missing PySide6), config writer tests in `test_config.py`. Message boxes are recorded instead of shown.

### Decisions made while building M8 (no need to revisit unless the user asks)
- **The CLI records history too**, not only the GUI, whenever it uses the database; `--no-cache` means no database, so no history. There is no separate opt-out flag (decision 7 says the text is always stored).
- **Cancelled scans are not saved** to history (they'd look complete later); their partial results stay in the window and can be exported.
- **History snapshots leave raw responses out**; raw JSON comes back from the cache while it lasts.
- **No analysis polling after a GUI upload either**: a message gives the analysis id and VirusTotal link and says to scan again later. Upload is offered only for files dropped in the current scan (a run loaded from history has no files).
- **`PySide6-Essentials` instead of `PySide6`** for the `gui` extra (same API for what we use, far smaller install).
- GUI settings write `config.toml` only for the three non-key options; the dialog refuses to rewrite a `config.toml` with tables or arrays.

### What M7 built
- **`hashing.py`:** `hash_file(path, chunk_size=1 MiB)` gives `FileHashes(path, size, md5, sha1, sha256)` in one streaming pass (`usedforsecurity=False` for MD5/SHA-1); `human_size()`.
- **`VirusTotal.upload(path)`:** `POST /files` (multipart field `file`) for files up to 32 MB; bigger ones `GET /files/upload_url` first (the answer's `data` is a one-time URL, which must be https) and post there; over 650 MB is `BadInput` before any request. Returns the analysis id (`data.type == "analysis"`); errors map through the same `check()` as lookups. Upload timeout 600 s.
- **`Cache.forget(source, type, value)`:** drops one cached answer; used after an upload so the next scan asks VirusTotal again instead of reusing "not found".
- **CLI:** `scan --hash-file PATH` (repeatable; must exist) prints each file's three hashes and adds a sha256 indicator (`original` = file name; identical files dedupe). With only `--hash-file`, stdin is not read; TEXT or `-f` can be combined with it. `--upload`: needs `--hash-file` and a VirusTotal key, and refuses a stdout export (the prompt would mix into it; use `-o`). After the verdict table, each file whose VirusTotal lookup was **not_found** gets the warning (paying subscribers can download uploads) and a prompt; only the exact word `upload` uploads, Enter or anything else skips, EOF stops all further uploads. Known files and failed lookups are never offered (the message says why). Each upload counts against the VirusTotal daily quota; one `RateLimited` waits (`QUOTA_RETRY_AFTER`, 61 s) and retries once, a second quota error is "quota used up".
- **Tests (now 510):** `test_hashing.py` (FIPS/RFC test vectors for "abc", chunk boundaries, empty and missing files), upload tests in `test_sources_virustotal.py` (direct, upload_url path, size limit, bad URL, error mapping) and `test_upload_cli.py` (only sha256 looked up, no stdin read, dedupe, typed confirmation, every wrong answer skips, EOF, one confirmation per file, known and failed lookups not offered, cache cleared after upload, failure message, rate-limit retry, option errors). New hand-built fixture `virustotal/upload_url.json`.

### Decisions made while building M7 (no need to revisit unless the user asks)
- **`--hash-file` is a repeatable option on `scan`** (`--hash-file a --hash-file b`), since Typer has no variadic options; `triage --hash-file X` still works through the default-command routing.
- **The confirmation word is case-sensitive** (`upload`, not `UPLOAD`) and leading/trailing spaces are ignored.
- **No analysis polling.** The CLI prints the analysis id and the VirusTotal link and tells you to scan the hash again later; waiting minutes inside the CLI wasn't worth it. M8 decided the GUI doesn't poll either.
- **Tests never use EICAR**, because antivirus on Windows runners may quarantine it mid-test.

### What M6 built
- **`export/`:** `common.py` (`defang`, `defang_url`, `defang_derived`, `Row` with `links()`, `notes()`, `queried_as()`; `rows`, `tally`, `timestamp`), `markdown.py`, `text.py`, `csv_.py`, `json_.py`; `export.render(run, fmt, names, defang=None)`, `FORMATS`, `DEFANG_BY_DEFAULT = {md, txt}`.
- **Markdown:** summary line ("IOC triage: 1 malicious, 2 unknown (3 indicator(s), date UTC)"), a five-column table (Indicator, Type, Verdict, Top reason, Sources), then a Details section per indicator: derived-from, "queried as stripped URL", reasons ("(info)" prefix), notes (errors, quota, "no API key for ..."), and links to each source's page that answered. A row with no reason shows its first note in the table. Cells escape `|` and backslashes; indicators are in inline code. Output is pure ASCII (the link separator is ", ", since "·" broke on the Windows console).
- **CSV:** columns indicator, type, as_written, derived_from, verdict, reasons, notes, sources_answered, sources_applicable, links. Formula-injection guard: a leading `'` on cells starting with `= + - @`, tab or CR. Raw values unless `--defang`.
- **JSON:** `Run.model_dump_json(indent=2)`; `--json` is `--format json`.
- **CLI:** `scan --format md|txt|csv|json` prints only the export to stdout (no live rows or table); `-o FILE` writes it (format from `--format`, else the extension, else md), and the table still prints. `--defang/--no-defang` overrides the per-format default. `--json` with a different `--format` is an error. Files are UTF-8; `.csv` gets a BOM (`utf-8-sig`) for Excel. Stdout falls back to `errors="replace"` on consoles whose code page can't encode the text.
- **Tests (now 471):** `test_export.py` (defang per type and refang round-trip, md/txt/csv/json content, cell escaping, formula injection, empty run) and CLI tests in `test_cli.py` (stdout formats, suffix inference, flag beats suffix, conflicts, bad format).

### Decisions made while building M6 (no need to revisit unless the user asks)
- **Defang hashes never; IPv6 defangs only its first colon** (`2001[:]db8::1`); emails become `user[@]domain[.]tld`. Links to source pages (virustotal.com etc.) are left live, since they point at the vendors, not the indicator.
- **CSV and JSON are not defanged by default** (they feed tools). `--defang` on csv defangs the indicator and derived_from columns; `as_written` stays as the alert had it. JSON is never defanged (it is the raw run).

### What M5 built
- **`models.py`:** `VerdictLevel` (malicious, suspicious, no_detections, unknown; `.label` gives "no detections"), `ReasonSeverity` (malicious, suspicious, **info**), `Reason`, `Coverage(answered, applicable)` (prints "2/3"), `Verdict`, `Run(id, created_at, indicators, results, verdicts)`.
- **`verdict/default_rules.toml`** (shipped as package data; its header documents the format) and **`verdict/rules.py`:** pydantic-validated rules (`extra="forbid"`, so typos fail), ops `== != > >= < <= contains in`, `source` as a name or an ordered list, optional `types` and `enabled`, `text` templates. `load_rules(path)` merges a user file over the defaults by id; `replace_defaults = true` starts empty; `[no_detections]` (`require_sources`, `max_flags`, `min_engines`, `flag_signals`, `engine_signal`) replaces the default. Errors are `RulesError` with the file and field.
- **`verdict/scorer.py`:** `score()`/`score_all()`. A rule with several sources uses the first one whose `ok` result has the signal (so `young_domain` = RDAP, else VirusTotal). Comparisons never mix types (`True` is not `1`, numeric strings are not numbers); text compares case-insensitively. Templates fill `{value}`, `{source}` (display name) and any other signal of that result, "unknown" if missing; only `{word}` placeholders, no `str.format`. Several matched rules on the same (source, signal) keep only the worst (so 7 VT detections give one reason, not two). Level = worst severity; info never changes it; otherwise `no_detections` if every required source answered `ok` with flags <= `max_flags` and engines >= `min_engines`; otherwise `unknown`. Coverage counts every result except `skipped_no_key`; answered = ok or not_found.
- **Default rules:** VT malicious >= 3 malicious, >= 1 suspicious, suspicious >= 2 suspicious; URLhaus and MalwareBazaar listed malicious; AbuseIPDB confidence >= 75 malicious, >= 25 suspicious, Tor suspicious; young domain (< 30 days) suspicious; GreyNoise classification malicious suspicious; info: GreyNoise RIOT, InternetDB CVEs. The README has the full table.
- **CLI:** `scan` prints the live rows (unless `-q/--quiet`), the count line, then a verdict table (indicator with "from ..." for derived ones, type, coloured verdict badge, reasons, sources answered/applicable) and a tally line. Rows with no matched rule explain why: "no rule matched", a non-answer's summary ("RDAP: no RDAP service for .de; age unknown", errors, quota), "no API key for VirusTotal, URLhaus", or "no source checks this indicator type". `--rules FILE` (or `rules_file`); a bad file fails with exit 2 before any lookup. `--json` now prints the whole `Run`. New `triage rules` (table of the rules in effect) and `triage rules --dump` (the default file).
- **Tests (now 436):** `test_verdict.py` (every op, loading/merging/validation errors, scoring, fallback, templates, coverage, CLI). conftest has an opt-in `no_rate_limits` fixture for CLI tests that use VirusTotal (its real 4/min bucket made one test wait 15 s).

### Decisions made while building M5 (no need to revisit unless the user asks)
- **"info" severity** was added for context reasons (GreyNoise RIOT, CVEs on exposed services) that never change the verdict and don't block "no detections".
- **`no_detections` also needs `min_engines = 1`**, so a URL VirusTotal knows but hasn't analysed yet stays unknown.
- **Run history is not stored yet.** The `runs`/`run_items` tables, `triage history clear` and decision 7's raw-text storage are left for when history is first used (the M8 History panel); no milestone in M3 to M7 reads them. (Done in M8.)

### What M4 built
- **`sources/abuseipdb.py`:** `/check?ipAddress=&maxAgeInDays=90`, headers `Key` and `Accept: application/json`. 60/min (burst 3), 1,000/day quota, TTL 12 h. Signals `confidence`, `total_reports`, `distinct_users`, `is_whitelisted` (only when not null), `is_tor`, `usage_type`, `country`, `isp`, `last_reported_at`. Every IP is `ok` (no reports is not "not found"). 429 with `X-RateLimit-Remaining: 0` is `QuotaExhausted`, any other 429 is `RateLimited(Retry-After)`; error text from `errors[0].detail`.
- **`sources/abusech.py`** (shared `AbuseChSource`: `Auth-Key`, 20/min burst 2, concurrency 1), **`urlhaus.py`** and **`malwarebazaar.py`**. URLhaus: `url/` (stripped URL unless `--full-urls`), `host/` for domains and IPv4, `payload/` with `md5_hash`/`sha256_hash`; `no_results` is not found, `invalid_*` is BadInput; also accepts the documented `query_staus` typo; TTL 6 h. Signals `listed`, `url_status`, `threat`, `tags`, `blacklists` (only lists that don't say "not listed"), `payload_count`, `url_count`, `online_count`, `first_seen`, `signature`, `file_type`. MalwareBazaar: `query=get_info&hash=` for MD5/SHA1/SHA256; `hash_not_found` is not found, `illegal_hash` is BadInput (so if MD5/SHA1 turn out not to be accepted, that shows as a clear error); success is detected by a non-empty `data` list, not by the undocumented `ok`. Signals `listed`, `signature`, `tags`, `file_type`, `file_name`, `first_seen`, `delivery_method`, `sha256`.
- **`sources/rdap.py`:** IANA bootstrap cached as `rdap-dns.json` in the platformdirs user cache dir (`IOC_TRIAGE_CACHE_DIR` overrides) for 24 h; a stale copy is used if IANA is down. Looks up the registrable domain (`extract.registrable_domain`, the bundled PSL) and follows redirects. TLD without RDAP raises the new **`Unsupported`** error, which the runner turns into status `unsupported` with the message as summary ("no RDAP service for .de; age unknown"), not cached. 404 is not found ("may be unregistered"). Signals `domain_age_days`, `registered_at`, `expires_at`, `registrar`, `status`. 30/min, TTL 7 d.
- **`sources/greynoise.py`:** IPv4 only; always enabled (keyless works); header `key` when set. 404 is not found but still carries `noise=false`/`riot=false` signals. 429 is `QuotaExhausted` for the rest of the run (decision 8); 10/min, concurrency 1, TTL 1 d for both outcomes to save the tiny allowance. Signals `noise`, `riot`, `classification`, `name` (not when "unknown"), `last_seen`.
- **Registry order:** VirusTotal, AbuseIPDB, URLhaus, MalwareBazaar, RDAP, GreyNoise, InternetDB. `Source._post_form` helper; the CLI prints "(queried as X)" whenever `queried_as` is set (stripped URLs and RDAP's registrable domain).
- **Tests (now 380):** `test_sources_abuseipdb.py`, `test_sources_abusech.py`, `test_sources_rdap_greynoise.py`, and `tests/helpers.py` (`fx`, `ind`). Fixtures: RDAP (bootstrap trimmed to five services, `example.com`) and GreyNoise `not_observed.json` were **recorded live**; AbuseIPDB, URLhaus, MalwareBazaar and the GreyNoise noise/RIOT bodies are **hand-built** from the docs. Each fixture folder has a README saying which. conftest now also isolates `IOC_TRIAGE_CACHE_DIR`.
- **Checked live on 2026-12-04** with a scratch DB: RDAP answered for `github.com` (via `www.github.com`) and returned "age unknown" for `.de`; GreyNoise keyless returned 404 for 8.8.8.8 and 1.1.1.1.

### Decisions made while building M4 (no need to revisit unless the user asks)
- **One file per source**, as in the plan layout, plus `abusech.py` for the shared base.
- **RDAP's bootstrap lives in a cache file, not SQLite:** sources only get an HTTP client, and a file avoids giving them the database.
- **`unsupported` is emitted** only when a source supports the indicator type but can't serve this value (RDAP TLDs). Types a source never supports still yield nothing.
- An early M4 test run wrote the trimmed bootstrap fixture to the real user cache folder before conftest isolated it; the file and the empty folders it created were deleted the same day.

### Decisions made while building M3 (no need to revisit unless the user asks)
- **VT `QuotaExceededError`:** our bucket keeps to 4/min, so the first one waits 61 s (as a rate limit) and a second in a row means the day or month is gone: the source stops with `quota_exhausted` and the SQLite counter is set to 500 so other processes stop too. A success in between resets the count.
- **VT runs one lookup at a time** (`concurrency = 1`), so direct indicators use the quota first.
- **`.env` is read from the current directory**, not the config folder.
- **Keys in `config.toml` are accepted** (lowest priority above keyring) but `setup` and `set-key` only ever write to the keyring.
- **Not done: the opt-in `pytest -m live` run.** Wiring it means letting live-marked tests skip the network guard and read the user's real keys; the session's permission check blocked that change, so it waits for the user's decision. The `live` marker is still registered in pyproject.

### Decisions made while building M2 (no need to revisit unless the user asks)
- **CLI routing:** a bare first argument that isn't a subcommand name goes to `scan`. Text that is exactly a subcommand name (`extract`, `scan`) needs `triage scan extract`. `triage` with no arguments still shows help, so piping into a bare `triage` shows help; use `triage scan` or `triage -f -` for stdin.
- **Network guard on Windows:** asyncio's Proactor loop builds its self-pipe with `socket.socketpair()`, which connects to 127.0.0.1, so the guard now allows literal loopback addresses. DNS (`getaddrinfo`) and `create_connection` stay blocked, and `test_network_still_blocked` checks that.
- **Unsupported pairs yield nothing.** The `unsupported` status exists but the runner doesn't emit one per (indicator, source) pair the source can't handle; the CLI instead lists indicator types no source covers. Sources without a key yield `skipped_no_key` per indicator.
- **InternetDB:** IPv6 is supported. TTL for not_found is 1 day (hit 7 days, matching the weekly update).
- **Cache hits re-parse the stored raw JSON**, and a cached body the parser can't read is fetched again.
- **Quota is counted per HTTP request** (retries count) and only when a cache is in use; `--no-cache` runs have no quota counter. Revisit in M3 if VT needs it with `--no-cache`.
- **Keys:** the CLI passes no keys yet; M3 wires config into `build_sources`.

### Decisions made while building M1 (no need to revisit unless the user asks)
- **Filename-like TLDs:** real TLDs that are also file extensions are listed in `FILENAME_LIKE_TLDS` (`zip`, `mov`, `py`, `sh`, `md`, `rs`, `pl`, `app`, `one`, ...). A bare match such as `invoice.zip` is dropped unless it was defanged (`evil[.]zip`) or is a URL host or email domain.
- Hashes made of one repeated character (`000…0`) are dropped. Hex runs inside longer alphanumeric runs are never split into hashes.
- Email values are lowercased whole, including the local part.
- The allowlist also accepts IPs and CIDRs. A URL or email whose host or domain is allowlisted is dropped together with its derived indicator.
- The bare `triage "text"` routing that M2 needed is solved; see the M2 decisions.

## Ground rules for new sessions
- Follow the plan below. Don't reopen decisions in section 5 unless the user asks.
- **Front ends: a CLI (Typer) and a PySide6 desktop GUI. No web UI, no hosted version.** The user rejected both.
- Each user brings their own keys. The tool must work with **zero keys**: extraction works offline, InternetDB, RDAP and keyless GreyNoise need no key, and sources without a key are skipped.
- Never make live API calls in tests or CI (use respx). Never commit API keys; ship `.env.example`.
- The API facts table was checked against the vendors' docs on 2026-12-04. Re-check a source's docs before building its plugin if anything looks off. The VirusTotal upload endpoints were verified against the v3 docs on 2026-12-04, before M7.
- Work milestone by milestone. Each one ends with something runnable and with tests passing.
- **Git:** the remote is `origin` = https://github.com/TomKaster/ioc-triage, default branch `main`. **Once the user approves a milestone, commit it and push it to `origin/main`.** Don't push before that approval. The repo uses standard **SHA-1** object IDs. It was first created as SHA-256, but `actions/checkout` can't check out SHA-256 repos (actions/checkout#1843), so on 2026-12-04 it was deleted and recreated as SHA-1. Don't switch to SHA-256.
- **Keep this file current.** Every milestone commit must include an updated `handoff.md`. In it:
  - Update the **Status** section: what the milestone built, test count and lint state, and the next step.
  - Add the decisions made while building the milestone.
  - Refresh the "Last updated" date.
  - Correct anything that is now stale.

  A milestone isn't ready for the user's approval until this file matches the code. The same applies to other commits that change something recorded here, such as CI or the repo setup.

## Done criteria for M0, M1 and M2
- **M0:**
  - `pyproject.toml` (hatchling, src layout, Python >=3.11, entry points `triage` and `triage-gui`, extras `gui` and `keyring`), MIT LICENSE, `.gitignore`, `.env.example`, a README stub, ruff and pytest config.
  - GitHub Actions matrix: Windows, macOS and Linux × Python 3.11 to 3.13.
  - `uv run triage --version` works and `uv run pytest` passes.
- **M1:**
  - `ioc_triage/extract/` with refang, patterns and extractor.
  - `Indicator` model in `models.py`.
  - Private and reserved IPs are dropped. Allowlist with suffix matching. PSL validation through tldextract with its bundled snapshot and **no network access**.
  - Email domains and URL hosts become derived indicators. URLs keep their full form in `value`; query and fragment are stripped only when sent to a source (decision 5).
  - `triage extract "text"`, `triage extract -f file`, and a `--json` flag.
  - A thorough test corpus: defanged forms, filenames that look like domains, `1.2.3.4.5`, IPv6, hashes inside longer hex strings, trailing punctuation, deduplication.
- **M2:**
  - `SourceResult`, `Signal` and `SourceStatus` models; the `Source` base class, typed errors and the registry with entry-point plugins.
  - SQLite cache (WAL, TTLs, platformdirs location, `schema_version` and migrations) and the SQLite daily quota counter.
  - Async token bucket and backoff; the runner streams results and owns retries.
  - InternetDB source with respx tests from recorded fixtures.
  - Runnable: `uv run triage "<sample text>"` shows live per-source results, and a second run is served from the cache (checked live on 2026-12-04: 4 lookups, then 4 from cache).

---

# Approved plan (copied from the planning session)

## Context
This replaces a single-source VirusTotal script (certutil, then a hash lookup, then raw JSON). The gap it fills: analysts with no SOAR platform who paste an alert, email headers or a log snippet and want every indicator checked against several free intel sources at once. The output is one verdict per indicator, with reasons, ready to paste into a ticket. It's a local, one-command-install tool with a CLI and a **native desktop GUI (PySide6)** over one core library. Decided: it's a personal, open-source tool. Each user brings their own free keys and is responsible for each source's terms, and the README says so plainly. The browser UI and a hosted version were rejected: a hosted version would send pasted alert text to a server, and VirusTotal's terms forbid running a service on a free key. The project folder is empty, so this is a new build (Python 3.12.3 is on this machine; uv and pipx are not installed yet).

## API facts checked today (2026-12-04)
| Source | Endpoint and auth | Free limits and terms | Notes for our code |
|---|---|---|---|
| **VirusTotal v3** | `https://www.virustotal.com/api/v3`, header `x-apikey`. `GET /files/{md5,sha1,sha256}`, `/ip_addresses/{ip}`, `/domains/{d}`, `/urls/{id}` | 4 requests/min, 500/day; the daily quota resets at 00:00 UTC. **Terms: the public key must not be used in commercial products or in business workflows that don't contribute files.** Every queried IoC is added to VT's dataset. | URL id = `urlsafe_b64encode(url).rstrip("=")` (confirmed). Stats are in `data.attributes.last_analysis_stats` (`malicious`, `suspicious`, `harmless`, `undetected`, ...). Domains have `creation_date`, which works as a fallback for RDAP. Errors are `{"error":{"code","message"}}`. **Match on `code`**: 401 is `WrongCredentialsError`/`AuthenticationRequiredError`/`UserNotActiveError`; 403 is `ForbiddenError`; 404 is `NotFoundError` ("not seen"); 429 is `QuotaExceededError` (per minute or per day) or `TooManyRequestsError`; 503/504 are transient. |
| **AbuseIPDB v2** | `GET https://api.abuseipdb.com/api/v2/check?ipAddress=&maxAgeInDays=90`, headers `Key` and `Accept: application/json` (without `Accept` the response is HTML) | 1,000 checks/day | Fields: `abuseConfidenceScore`, `totalReports`, `isWhitelisted` (can be null), `isTor`, `usageType`, `lastReportedAt`. Returns `Retry-After` and `X-RateLimit-Remaining`/`-Reset` headers. Errors are `{"errors":[{detail,status}]}`. |
| **URLhaus** | `POST https://urlhaus-api.abuse.ch/v1/url/` (form field `url`), `/v1/host/` (`host`), `/v1/payload/` (`md5_hash`/`sha256_hash`). Header `Auth-Key`, free key from auth.abuse.ch | No published number; "fair use". Unusually heavy use can bring a block of up to 72 hours. Commercial use may need a paid Spamhaus subscription. | `query_status`: `ok`, `no_results`, `invalid_*`. Fields: `url_status` (online/offline), `threat`, `tags`, `blacklists`. |
| **MalwareBazaar** | `POST https://mb-api.abuse.ch/api/v1/`, form `query=get_info&hash=`. Header `Auth-Key` (same key) | Same as URLhaus | The docs conflict on whether MD5/SHA1 are accepted; a test will settle it. `query_status`: `ok`/`hash_not_found`/`illegal_hash`. Fields: `signature`, `tags`, `first_seen`, `file_type`. |
| **Shodan InternetDB** | `GET https://internetdb.shodan.io/{ip}`, no key | No published rate limit. Data updates weekly. **Free for non-commercial use only.** | Tested: a 404 returns `{"detail":"No information available"}`, which is "not seen", not an error. Fields: `ports`, `hostnames`, `tags`, `vulns`, `cpes`. |
| **GreyNoise Community** | `GET https://api.greynoise.io/v3/community/{ip}`, header `key` (optional). IPv4 only | Without a key: about 10/day (the docs say 10 in one place and 100 in another). Free key: 50/week, and **only for accounts with a business email** (no Gmail and similar). | A 404 means "not observed", with `noise:false, riot:false`. Fields: `classification`, `name`, `riot`, `last_seen`. |
| **RDAP** | IANA bootstrap `https://data.iana.org/rdap/dns.json` maps the TLD to a base URL; then `GET {base}domain/{name}`. Tested on `.com` with Verisign. | Per-registry limits | `events[eventAction=="registration"].eventDate` (tested). **Tested gap:** de, cn, jp, ru, it, es, io and co have no RDAP. Fallback is VT `creation_date`, otherwise "age unknown". rdap.org refused automated fetches, so we use the IANA bootstrap directly and cache it for 24h. |

## 1. Stack
- **Core:** Python 3.11+, **httpx (async)** with one shared `AsyncClient`, and **Pydantic v2** models. They are used for validation, JSON export and the web layer.
- **CLI:** **Typer**, with **Rich** for tables and live progress. Progress matters: VT's 4/min limit makes a 20-indicator paste take minutes.
- **Desktop GUI:** **PySide6 (Qt 6)** as an optional extra (`ioc-triage[gui]`, command `triage-gui`), so the CLI install stays light.
  - It works on Windows, macOS and Linux, and Qt's model/view table suits a list of results that fills in row by row.
  - Async approach: the asyncio engine runs on a worker `QThread` with its own event loop and sends each result to the window through Qt signals. That avoids depending on qasync.
  - No network port is opened, so there's no localhost attack surface.
  - A standalone Windows .exe via PyInstaller is a later option.
- **Storage:** stdlib `sqlite3`, run through `asyncio.to_thread`, with WAL mode. That means no ORM and no aiosqlite dependency. The DB lives under the `platformdirs` user data dir.
- **Config:** `pydantic-settings` reads env vars, then a `.env` file, then a TOML file in the `platformdirs` user config dir. **`keyring`** is an optional extra (`ioc-triage[keyring]`) and is read last.
- **Extraction helpers:** stdlib `ipaddress` for IPs and private/reserved filtering, and **`tldextract` with its bundled snapshot, network disabled** to validate domains against the Public Suffix List. That cuts false positives like `file.exe` or `config.json`.
- **Rate limiting:** a small in-house async token bucket per source, plus a daily quota counter kept in SQLite. Backoff uses `Retry-After` when present, otherwise exponential with jitter, capped.
- **Dev tooling:** uv, hatchling, pytest, pytest-asyncio, **respx**, ruff, and mypy (non-strict). GitHub Actions runs on Windows, macOS and Linux with Python 3.11 to 3.13.

## 2. Repo layout and plugin interface
```
ioc-triage/
  pyproject.toml           # [project.scripts] triage = "ioc_triage.cli:app"
  .env.example  README.md  LICENSE  rules.example.toml
  src/ioc_triage/
    models.py              # Indicator, SourceResult, Signal, Verdict, Run
    extract/  refang.py  patterns.py  extractor.py   # text -> list[Indicator]
    sources/  base.py  registry.py  virustotal.py  abuseipdb.py
              urlhaus.py  malwarebazaar.py  internetdb.py  greynoise.py  rdap.py
    engine/   runner.py  ratelimit.py  cache.py      # orchestrates lookups
    verdict/  rules.py  default_rules.toml  scorer.py
    export/   markdown.py  text.py  csv_.py  json_.py  (stix.py later)
    hashing.py             # streaming hashlib md5/sha1/sha256
    config.py  storage.py  # settings + SQLite schema/migrations
    cli.py
    gui/  app.py (entry)  main_window.py  results_model.py (QAbstractTableModel)
          detail_pane.py  settings_dialog.py  history_panel.py  worker.py (QThread + asyncio)
  tests/  fixtures/ (recorded JSON per source)  test_extract.py  test_refang.py
          test_sources_*.py (respx)  test_verdict.py  test_cache.py  test_ratelimit.py
          test_cli.py  test_gui.py (pytest-qt, model + worker only)
```

**Source interface** (`sources/base.py`):
```python
class Source(ABC):
    name: ClassVar[str]                      # "virustotal"
    supports: ClassVar[frozenset[IndicatorType]]
    key_setting: ClassVar[str | None]        # "VT_API_KEY", None if keyless
    rate: ClassVar[RateLimit]                # per_minute, per_day (None = unlimited)
    ttl: ClassVar[TTLPolicy]                 # hit / not_found TTLs

    def __init__(self, client: httpx.AsyncClient, api_key: str | None): ...
    def enabled(self) -> bool                # False if key required but missing
    async def fetch(self, ind: Indicator) -> RawResponse   # HTTP only; raises SourceError subclasses
    def parse(self, ind: Indicator, raw: RawResponse) -> SourceResult  # pure: raw JSON -> status + signals
```
- `fetch` and `parse` are separate so parsing can be tested from fixtures with no HTTP. It also lets a cache hit be parsed again after the rules or the parser change.
- Errors are typed: `AuthError` (401/403), `NotFound` (turned into status `not_found` with no error), `RateLimited(retry_after)`, `Transient` (timeout, 5xx), `BadInput`.
- The runner owns retries and backoff. Sources never sleep.
- Built-in sources are listed in `registry.py`. Third-party sources load from the entry-point group `ioc_triage.sources`. That costs a few lines now and gives an extension point later.
- A source with no key is reported as `skipped (no key)` and the run continues.

**Runner flow:**
1. Extract the indicators and dedupe them.
2. Fan out (indicator × enabled supporting source) as tasks.
3. Each task checks the cache, then waits on the source's bucket, fetches, parses and stores the result.
4. Results stream out as an async iterator. The CLI and the GUI worker both consume that stream.
5. When the daily quota runs out, the remaining tasks for that source are marked `quota_exhausted` and nothing blocks.

## 3. Data model
**Pydantic (in memory and in exports):**
- `Indicator`: `type` (md5|sha1|sha256|ipv4|ipv6|domain|url|email), `value` (normalized: hashes in lowercase, domains in lowercase with no trailing dot and IDNA-encoded, URLs refanged), `original` (as it appeared, possibly defanged), `derived_from` (for example an email's domain).
- `Signal`: the normalized fact a rule can test, such as `("virustotal","malicious_count",7)`, `("urlhaus","listed",True)`, `("rdap","domain_age_days",12)` or `("abuseipdb","confidence",85)`. Rules only ever see signals, never raw JSON.
- `SourceResult`: `source`, `indicator`, `status` (ok|not_found|skipped_no_key|unsupported|rate_limited|quota_exhausted|error), `signals`, `summary` (one human line), `link` (GUI URL for the analyst), `raw` (dict), `fetched_at`, `from_cache`, `error`.
- `Reason`: `rule_id`, `text` (for example "VirusTotal: 7/72 engines flag as malicious"), `source`, `severity`.
- `Verdict`: `level` (malicious|suspicious|no_detections|unknown), `reasons`, `coverage` (sources answered / sources applicable).
- `Run`: `id`, `created_at`, `indicators`, `results`, `verdicts`.

**SQLite (`schema_version` table plus forward-only migrations):**
- `cache(source, ioc_type, value, status, raw_json, fetched_at, expires_at, PK(source,ioc_type,value))`. Errors are never cached. `not_found` gets a shorter TTL than a hit (defaults: hit 24h, not_found 6h, RDAP 7d, InternetDB 7d to match its weekly update).
- `quota(source, utc_day, used, PK(source,utc_day))` keeps the 500/day VT counter correct across CLI and GUI processes.
- `runs(id, created_at, input_sha256, input_text, indicator_count, summary_json)`. The raw text is always stored (decision 7).
- `run_items(run_id, ioc_type, value, verdict, reasons_json)`. Detail comes back from the cache, or from a snapshot if the cache has expired.

**Rules** (`default_rules.toml`, which a user file can override). Rules are structured, with no `eval`:
```toml
[[rule]] id="vt_malicious"   source="virustotal" signal="malicious_count" op=">=" value=3  verdict="malicious"
[[rule]] id="urlhaus_listed" source="urlhaus"    signal="listed"          op="=="  value=true verdict="malicious"
[[rule]] id="young_domain"   source="rdap"       signal="domain_age_days" op="<"   value=30  verdict="suspicious"
[[rule]] id="abuseipdb_high" source="abuseipdb"  signal="confidence"      op=">="  value=75  verdict="malicious"
[no_detections] require_sources=["virustotal"] max_flags=0   # VT saw it, 0 detections, no rule matched
```
- The highest severity among the matched rules wins.
- `unknown` means no source answered, or nothing matched and the `no_detections` conditions weren't met. The tool never says "clean".
- The README documents every rule.

## 4. Milestones (each one ends in something runnable)
- **M0 Scaffold:**
  - pyproject, uv, ruff, pytest and CI matrix.
  - `triage --version` works after `uv tool install .`.
- **M1 Extraction:**
  - Refang: `hxxp`, `[.]`, `(.)`, `(dot)`, `[@]`, `[at]`, `[:]`.
  - Regexes, with validation through ipaddress and the PSL.
  - Drop private/reserved IPs. Allowlist with suffix matching (`corp.example.com` covers subdomains).
  - Email gets its domain as a derived indicator.
  - Runnable: `triage extract "text"` prints a table or `--json`. This milestone has the most tests.
- **M2 Engine, first source:**
  - Models, the SQLite cache, the token bucket and the runner, with InternetDB as the first source since it needs no key.
  - Runnable: `triage "text"` shows live per-source results. A second run is served from the cache.
- **M3 VirusTotal and config:**
  - Settings from env, `.env`, the TOML config and keyring.
  - `triage config show` shows sources and key status with keys masked. `triage config set-key vt` stores to keyring.
  - `triage setup` walks through each source: it opens the signup page, asks for the key (hidden input) and saves it to keyring. The tool stays fully usable with zero keys.
  - VT plugin covering all 4 types, the daily quota counter, and 429 handling by `error.code`.
  - Runnable: a real lookup with the user's own key.
- **M4 Remaining sources:**
  - AbuseIPDB, URLhaus, MalwareBazaar, RDAP (bootstrap, with VT `creation_date` as fallback) and GreyNoise (optional).
  - Each one ships with respx tests from recorded fixtures.
- **M5 Verdicts:**
  - Rule loader, scorer and reasons.
  - Runnable: the CLI output becomes a verdict table with reasons. `--rules path.toml` overrides the defaults.
- **M6 Export:**
  - `--format md|txt|csv|json` and `-o file`.
  - The Markdown is ticket-ready: a verdict summary line, then a table, then reasons, then links to each source's page.
- **M7 Local files:**
  - `triage --hash-file path...` streams hashlib in chunks and looks up only the SHA256.
  - Opt-in `--upload` with a typed confirmation for each file, and only after a "not found" lookup (see decision 4).
- **M8 Desktop GUI (PySide6):** (built 2026-12-07; see "What M8 built") `triage-gui` opens a window with these parts:
  - **Top:** a paste box that also accepts dropped files (each file is hashed locally, never uploaded), a **Scan** button, and source-status chips such as "VT ✓" or "AbuseIPDB: no key".
  - **Middle:** a results table with columns Indicator, Type, Verdict (colored badge), Top reason and Sources answered. Rows fill in live from the worker thread.
  - **Bottom:** a detail pane with one tab per source: its summary, an "Open in browser" link to that source's page, and the raw JSON.
  - **Export:** copy Markdown to the clipboard (the main ticket workflow), or save CSV or JSON.
  - **History** in a side panel, read from the SQLite runs.
  - **Settings dialog** for keys (stored in keyring) and for the allowlist and rules file paths.
  - **Status bar:** VT quota used today and the number of queued lookups. A Cancel button stops a running scan.
- **M9 Release polish:** (built 2026-12-07; see "What M9 built")
  - README with a threat model, setup for each source's free key, and the rule reference.
  - `.env.example`.
  - Test `pipx install "ioc-triage[gui]"` and `uv tool install` on Windows, macOS and Linux.
- **Stretch:** STIX 2.1 export with `stix2` as an optional extra, an `--offline` cache-only mode, a PyInstaller Windows .exe and Explorer integration. Later work: watched folders and SOAR/SIEM integration.

## Verification
- `uv run pytest`: extraction corpus (defanged inputs, edge cases such as `1.2.3.4.5`, filenames that look like domains, IPv6 zones), verdict rules over hand-built signals, one parser test per source against recorded fixtures, respx tests for 401/404/429 with `Retry-After`/timeout, cache TTL expiry, and the token bucket against a fake clock. CI makes no live calls; respx is set to `assert_all_mocked`.
- Manual check per milestone: run the CLI command named in that milestone. After M3, one opt-in `pytest -m live` run uses the user's own keys locally and never in CI.
- M8: pytest-qt tests cover the results model and the worker's signal flow, with the engine mocked. Then a manual check: run `triage-gui`, paste a sample alert, watch the rows fill in, open the detail tabs, copy Markdown, and check History and the Settings dialog on Windows.

## 5. Decisions (answered 2026-12-04)
1. **Audience:** a personal, open-source tool. Users bring their own keys, and the README states each source's terms.
2. **Front ends:** a CLI and a PySide6 desktop app. No web UI, no hosting.
3. **License:** MIT.
4. **VirusTotal upload:** opt-in only.
   - CLI `triage --hash-file X --upload` and a GUI "Upload to VirusTotal…" action. Each file needs its own typed confirmation (`upload`) and a warning that paying VirusTotal subscribers can download uploaded files.
   - Upload happens only after a hash lookup comes back "not found".
   - There's no batch or silent upload, and no config setting can skip the confirmation.
   - Uses `POST /files`; for files over 32 MB it first gets an upload URL from `GET /files/upload_url`. Built in M7. Verified against the v3 docs on 2026-12-04: `POST /files` takes files up to 32 MB; `GET /files/upload_url` returns a one-time URL for files up to 650 MB.
5. **URL privacy:**
   - By default, query strings and fragments are removed before sending a URL to VirusTotal or URLhaus.
   - `--full-urls` (CLI) or a GUI toggle sends the whole URL.
   - Results note "queried as stripped URL".
6. **Derived lookups:** an email adds a lookup of its domain, and a URL adds a lookup of its host (domain or IP). Derived lookups are deduplicated against indicators already in the text, carry `derived_from`, and run after the direct lookups so the VirusTotal quota goes to direct indicators first. `--no-derived` turns them off.
7. **History:** the raw input text is always stored in `runs.input_text`.
   - The README warns that the local database holds alert content, and gives its location.
   - `triage history clear` and a GUI "Clear history" button delete it.
8. **GreyNoise:** keyless mode (about 10 lookups a day, IPv4 only). A key is used if one is configured. Quota errors are reported as `quota_exhausted` and don't fail the run.
9. **Names:** package `ioc-scanner` (import `ioc_scanner`), commands `ioc-scanner` and `ioc-scanner-gui`, repo `ioc-scanner`, app title "IOC Scanner". Changed 2026-12-07 from `ioc-triage`/`triage`/`triage-gui` because `ioc-triage` is taken on PyPI; the user chose the full rename, with a one-time migration of existing data and keys.
10. **Verdict levels:** `malicious`, `suspicious`, `no detections`, `unknown`. The tool never says "clean".
    - `no detections`: VirusTotal has seen the indicator with 0 detections and no rule matched.
    - `unknown`: no source has seen it.
    - Rename the `[clean]` rules block to `[no_detections]`.
