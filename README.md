# leaktrace

**Per-recipient document watermarking + forensic leak attribution.**

Every recipient of your document gets a copy that is **cryptographically unique** to them. If any copy leaks, `leaktrace attribute` tells you exactly who it came from — even after the leaker re-exported the PDF, stripped metadata, or cropped the footer.

![leaktrace hero](docs/img/01_hero.png)

---

## How it works

You feed `leaktrace` three things: a **master document** (`.docx`), a **recipients CSV**, and a **private secret key**. It produces one uniquely-watermarked PDF per recipient, and records every issue in a local SQLite ledger.

Each issued copy carries **four independent marker layers**. A leaker would have to defeat every one of them to escape attribution.

![four markers](docs/img/02_markers.png)

| # | Layer | Survives | Loses to |
|---|---|---|---|
| 1 | **Visible footer** — `Issued to: NAME · COMPANY · #ID` on every page | re-export, metadata strip | cropping |
| 2 | **PDF metadata** — custom `LeaktraceId` key in the PDF Info dict | re-export | `exiftool -all=` |
| 3 | **Invisible HMAC** — white-on-white 1pt text carrying the full HMAC-SHA256 | metadata strip, re-export | retyping, OCR-only export |
| 4 | **Image LSB** — recipient ID encoded in the least-significant-bits of a cover-image PNG | re-export, metadata strip, light recompression | full image replacement |
| — | **File SHA-256** — hash of the exact delivered file (auto-consequence of per-recipient content) | pass-along | recipient re-saving |

IDs are `HMAC-SHA256(secret_key, email.lower())[:8]` — **deterministic** (same email → same ID), **unforgeable** (nobody can craft an ID without the secret), and **compact** (8 hex chars).

---

## Attribution flow

When a leaked file turns up, `leaktrace attribute leaked.pdf` runs four independent probes and cross-references them against the ledger:

![attribution flow](docs/img/03_attribution_flow.png)

If any single probe hits, attribution is possible. If multiple hit, confidence approaches 100 %.

---

## Install

```bash
git clone https://github.com/ehansih/leaktrace.git
cd leaktrace
pip install -r requirements.txt
# plus system tools:
#   Ubuntu/Debian:  sudo apt install libreoffice qpdf
#   macOS (brew):   brew install libreoffice qpdf
```

Python 3.10+. Dependencies: `python-docx`, `pypdf`, `Pillow` (see `requirements.txt`).

---

## Quick start

```bash
# 1) one-time setup — generates secret_key + creates ledger.db
python3 leaktrace.py init

# 2) issue per-recipient PDFs from a master DOCX + a CSV of recipients
python3 leaktrace.py issue master.docx recipients.csv

# 3) when a leaked file surfaces, attribute it
python3 leaktrace.py attribute leaked.pdf
```

### Example session

![demo terminal](docs/img/04_demo_terminal.png)

### `recipients.csv` format

```csv
name,email,company
Jane Doe,jane@acme.com,Acme Corp
Raj Patel,raj@bharatnet.in,BharatNet
Maria Garcia,maria@eu-reg.eu,EU Regulator
```

`company` is optional. `email` is the identity anchor — the same email always yields the same ID across runs.

---

## Survivability against common attacks

Every attack defeats some markers — **no single attack defeats all four**. The only full-escape requires retyping the entire document by hand, at which point the leaker is leaking their own transcription, not yours.

![threat matrix](docs/img/05_threat_matrix.png)

*Verified end-to-end:* tested against `qpdf --decrypt`, `exiftool -all=`, and combined attacks on a real 22-page whitepaper. All retained 100 % confidence attribution.

---

## Commands

| Command | Purpose |
|---|---|
| `leaktrace init` | Generate `secret_key` + create `ledger.db` (one-time) |
| `leaktrace issue <docx> <csv>` | Produce personalised PDFs for each recipient |
| `leaktrace attribute <pdf>` | Identify the source of a leaked file |
| `leaktrace ledger` | List all issued copies |
| `leaktrace ledger --show ID` | Inspect one recipient's full record |
| `leaktrace ledger --remove ID` | Delete a recipient from the ledger |

### Output per issued copy

Every PDF in `./issued/` is also **AES-256 encrypted** via `qpdf` (PDF 2.0 / R=6):

- Opens freely — no password required to read
- Blocked: copy / extract / modify / assemble / annotate / high-res print
- Allowed: reading, low-res print, screen-reader access (for accessibility compliance)

---

## Security model

| Artifact | Sensitivity | Gitignored? |
|---|---|---|
| `config.yaml` (holds `secret_key`) | **Crown jewel** — anyone with this can forge IDs | Yes |
| `ledger.db` | Sensitive — maps IDs to emails | Yes |
| `issued/*.pdf` | Per-recipient, deliver individually | Yes |
| `master/emblem_base.png` | Extracted base image, not secret | Yes |
| `leaktrace.py`, `README.md`, etc. | Public | No — tracked |

On `init`, `config.yaml` is automatically `chmod 600`. Back it up separately. Losing it breaks your ability to forge-check or re-attribute.

---

## Legal / compliance notes

**Disclose the watermark.** On the cover of any document you leaktrace, add one sentence:

> *"This copy is uniquely watermarked for leak attribution."*

That one line:
- Makes tracking **lawful** under GDPR, India DPDP Act 2023, and CCPA (legitimate interest + disclosed)
- Deters the vast majority of casual leaks (people who know watermarking is in play simply don't leak)
- Doesn't reduce forensic strength — leakers rarely know *which* markers are used or *how* to strip them

---

## Limitations

- **Manual retyping** kills every text-based marker; image-LSB survives only if the leaker leaves diagrams intact.
- **Low-res re-screenshot of every page** kills LSB + metadata, but the visible footer survives unless cropped.
- **LLM summaries** contain none of your content by definition — nothing to attribute.

`leaktrace` doesn't stop determined leakers with unlimited effort. It makes attribution **cheap for you** and stripping **expensive for them**.

---

## Built for

Industry whitepapers, NDA-restricted reports, regulatory submissions, partner briefings, M&A data rooms — anywhere you need public or semi-public distribution with forensic accountability.

First used on the TASAF (Telecom AI Secure Adoption Framework) whitepaper.

---

## License

MIT. See [LICENSE](LICENSE). No warranty, express or implied — use at your own risk.
