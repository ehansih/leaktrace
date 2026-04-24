# leaktrace

Per-recipient document watermarking + forensic leak attribution.

Every recipient gets a file that is **cryptographically unique** to them.
If that file leaks, `leaktrace attribute` tells you exactly who it came from —
even after the leaker re-exported the PDF, stripped its metadata, or tried to
wash it.

## How it works

Each issued copy carries **four independent markers**, so the leaker must
neutralise every one of them to escape attribution.

| Layer | Location | Survives… |
|---|---|---|
| 1. Visible footer | Every page: `Issued to: NAME · COMPANY · #ID` | re-export, metadata strip |
| 2. PDF metadata | Custom keys: `LeaktraceId`, `LeaktraceIssuedAt` | re-export |
| 3. Invisible HMAC | White-on-white 1pt text with full HMAC-SHA256 | re-export, metadata strip |
| 4. LSB watermark | Least-significant-bits of a cover image (PNG) | re-export, metadata strip, light recompression |
| 5. File SHA-256 | Hash of the exact delivered file | the recipient not re-saving |

IDs are `HMAC-SHA256(secret_key, email.lower())[:8]` — deterministic per
recipient, unforgeable without the secret.

## Install

```bash
pip install -r requirements.txt
# plus: libreoffice, qpdf (on Ubuntu: apt install libreoffice qpdf)
```

## Quick start

```bash
# 1) one-time setup — generates secret_key + ledger.db
python3 leaktrace.py init

# 2) issue per-recipient PDFs
python3 leaktrace.py issue master.docx recipients.csv

# 3) when a leaked file surfaces
python3 leaktrace.py attribute suspicious.pdf
```

### recipients.csv format

```csv
name,email,company
Jane Doe,jane@acme.com,Acme Corp
Raj Patel,raj@bharatnet.in,BharatNet
```

`company` is optional. `email` is the identity anchor — the same email always
yields the same ID.

### Example attribution

```
$ python3 leaktrace.py attribute leaked.pdf

Attributing: leaked.pdf
Size:        1184.3 KB
SHA-256:     a4dd927c121f01aaad41b0008a08f2f2e0cc7e7dfa4ad94ef3228a8ed45cd630
------------------------------------------------------------------------

  ✓ MATCH — Raj Patel  <raj.patel@bharatnet.in>  (BharatNet)
    Recipient ID : #C90C870D
    Issued       : 2026-04-24T06:47:48+00:00
    Confidence   : 100.0%  (4 independent markers)
       · PDF metadata (LeaktraceId)
       · invisible HMAC in body text
       · visible footer ID
       · LSB watermark in image p000_i03_Im4.png
```

## Subcommands

| Command | Purpose |
|---|---|
| `init` | Generate `secret_key` + create `ledger.db` |
| `issue <docx> <csv>` | Produce personalised PDFs for each recipient |
| `attribute <pdf>` | Identify the source of a leaked file |
| `ledger` | List all issued copies |
| `ledger --show ID` | Inspect one recipient's record |
| `ledger --remove ID` | Delete a recipient from the ledger |

## Security model

- **`config.yaml` is the crown jewel.** It holds `secret_key`. Anyone with
  the key can forge IDs pointing at other recipients. Keep it offline,
  back it up separately, and `chmod 600` it (leaktrace does this on init).
- **`ledger.db` is sensitive but not catastrophic.** It maps IDs to emails;
  losing it means you can still prove "this copy was issued by us" but not
  to whom.
- **Disclose the watermark.** Add a line on your cover page: *"This copy is
  uniquely watermarked for leak attribution."* This makes the tracking
  lawful under GDPR / DPDP / CCPA and deters the vast majority of casual
  leaks.

## Output protections applied to every issued PDF

- AES-256 encryption (qpdf R=6)
- No open password (readers can view freely)
- Copy / extract / modify / assemble / annotate: blocked
- High-resolution printing: blocked
- Low-resolution printing + screen-reader access: allowed

## Limitations — what it does NOT defend against

- **Retyping** — leaker manually transcribes the document. Kills all text-based
  markers. Image-LSB marker still survives unless the diagrams are also redrawn.
- **Low-resolution re-screenshotting** — kills LSB + metadata, but visible
  footer survives if the leaker forgets to crop it.
- **Document reconstruction from an LLM summary** — by definition, no content
  of yours survives, so nothing to attribute.

Nothing stops a determined leaker with unlimited effort. The goal is to make
attribution cheap for you and stripping cheap for nobody.

## Files written

| Path | What | Commit? |
|---|---|---|
| `config.yaml` | Secret key + issuer name | **No** — gitignored |
| `ledger.db` | Recipient → ID mapping | **No** — gitignored |
| `issued/TASAF_v1.1_<ID>.pdf` | Personalised PDFs | **No** — gitignored |
| `master/emblem_base.png` | Extracted base image (for LSB) | **No** |
| `leaktrace.py` | The tool itself | Yes |
| `requirements.txt`, `README.md`, `.gitignore` | | Yes |

## License

MIT. Use at your own risk; no warranty expressed or implied.
