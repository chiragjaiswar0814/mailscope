# MailScope

MailScope is a **local Email Header and Phishing Analysis Workbench** intended for defensive triage and internal-style review. You can upload a suspicious `.eml` file or paste raw headers/body text, and MailScope will produce a structured analysis report covering sender/authentication metadata, routing hints, links, attachment indicators, and common phishing-style language patterns.

This is a **local educational tool**. Findings are presented as **risk indicators**, not proof of malicious intent.

## Why this is useful

Email threats often rely on subtle metadata and content cues:

- Sender display vs actual routing
- Authentication failures (SPF/DKIM/DMARC)
- Reply-to and return-path anomalies
- Shortened/IP-based links
- Attachment extension risk indicators
- Urgency / credential-harvesting language patterns

MailScope consolidates these into a consistent review flow that feels closer to an internal security workbench than a toy parser.

## Major features

- **Case management** with SQLite persistence
- **Input methods**
  - Upload `.eml`
  - Paste raw headers
  - Paste body text for link/language analysis
- **Header analysis**
  - From / Reply-To / Return-Path / Received / Message-ID / Subject / Date
  - Mismatch and formatting indicators
- **Sender chain view**
  - Parses `Received` headers into a readable hop table when possible
- **Authentication review**
  - Extracts SPF/DKIM/DMARC from `Authentication-Results` when present
  - Human-readable explanation strings
- **Link and attachment inspection**
  - URL extraction from body
  - IP host + URL shortener indicators
  - Displayed-domain vs actual-target mismatch detection (where link text is available)
  - Attachment extension risk flags (safe + descriptive)
- **Phishing indicator engine**
  - Urgency cues, account warnings, credential prompts, invoice bait, impersonation hints
- **Risk scoring**
  - Simple points-based score with a clear explanation and per-category components
- **Dashboard**
  - Total analyzed emails
  - Risk distribution
  - Most common suspicious domains
  - Recent cases
  - Recent high-risk cases
- **Printable HTML reports**
  - Case details + key findings in a print-friendly layout

## Architecture summary

- **FastAPI** serves HTML (Jinja2 templates) plus a small JSON endpoint.
- **SQLite** stores cases, saved analysis JSON, and extracted suspicious domains.
- The **analysis engine** is local-only and uses Python's standard library email parser.
- Frontend dependencies (Bootstrap) are **vendored locally** so the app works offline.

## Folder structure

```
app/            # FastAPI app, analysis engine, DB layer
templates/      # Jinja2 templates
static/         # CSS + vendored frontend assets
instance/       # SQLite DB (auto-created on first run)
sample_data/    # Demo .eml + header/body examples (seeded on first run)
uploads/        # Uploaded .eml files (local)
tests/          # pytest suite
```

## Linux setup (exact commands)

```bash
git clone <your-repo-url> mailscope
cd mailscope
make install
make run
```

Then open:

- `http://127.0.0.1:8000/dashboard`

### Dev mode (auto-reload)

```bash
make dev
```

### Alternative: single script

```bash
chmod +x run.sh
./run.sh
```

## Demo mode

On the first run, MailScope automatically:

- Initializes the SQLite DB in `instance/mailscope.sqlite3`
- Seeds a few realistic **harmless** demo cases from `sample_data/`
- Copies demo `.eml` files into `uploads/` so "Re-analyze" works out of the box

You can immediately open the dashboard and explore the seeded cases.

## Troubleshooting

- **ModuleNotFoundError: itsdangerous**
  - Run `make install` again (or `pip install -r requirements.txt`).
- **Port already in use**
  - Start on another port:
    - `uvicorn app.main:app --host 127.0.0.1 --port 8010 --reload`
- **Uploads folder missing**
  - Ensure `uploads/` exists (it is created automatically on startup).

## Tests

```bash
make test
```

## Future improvements

- More robust `Authentication-Results` parsing across vendor formats
- Optional local-only charts (Chart.js vendored)
- Tagging, assignment, and workflow states for cases
- Export to PDF via local print pipeline

---

Defensive/educational tool only.
