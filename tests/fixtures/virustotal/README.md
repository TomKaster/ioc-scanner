# VirusTotal fixtures

Hand-built on 2026-12-04 from the object shapes in the v3 docs (file, IP, domain and URL
objects, and the error format), not recorded: recording needs a real key, which no test or
CI run may use. Field names and types follow the docs; values are made up. Replace them with
recorded responses when a maintainer runs `pytest -m live` with their own key.

`analysis_queued.json` (the answer to `POST /files`) and `upload_url.json` (the answer to
`GET /files/upload_url`) are hand-built the same way, from the upload docs checked on
2026-12-04.
