#!/usr/bin/env python3
"""
leaktrace — per-recipient document watermarking + forensic leak attribution.

Subcommands:
  init       one-time setup: generate HMAC secret, create ledger.db
  issue      generate personalised PDFs from a docx template + recipients CSV
  attribute  identify which recipient a leaked file belongs to
  ledger     inspect or manage the recipient ledger

Marker layers applied to every issued copy:
  1. Visible footer — "Issued to: NAME · COMPANY · #ID"
  2. PDF metadata — custom keys recipient_id / recipient_mac
  3. Invisible white-on-white HMAC token inside the document body
  4. LSB-encoded recipient ID in the cover emblem
  5. Unique SHA-256 (automatic consequence of per-recipient content)

Attribution inspects ALL layers independently — any single one surviving
is enough to identify the source.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import hmac
import io
import json
import os
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from PIL import Image
from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml.ns import qn
from docx.oxml import OxmlElement
from docx.shared import Pt, RGBColor

__version__ = "1.0.0"

# ---------------------------------------------------------------------------
# paths / constants
# ---------------------------------------------------------------------------
ROOT = Path(__file__).resolve().parent
DB_PATH = ROOT / "ledger.db"
CONFIG_PATH = ROOT / "config.yaml"
ISSUED_DIR = ROOT / "issued"
MARKER_TAG = "LEAKTRACE-MAC"  # sentinel inside invisible-text watermark


# ---------------------------------------------------------------------------
# config (tiny YAML subset — we only store a secret key)
# ---------------------------------------------------------------------------
def load_config() -> dict:
    if not CONFIG_PATH.exists():
        die(f"config missing: {CONFIG_PATH}\nRun:  leaktrace init")
    data = {}
    for line in CONFIG_PATH.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        k, v = line.split(":", 1)
        data[k.strip()] = v.strip().strip('"').strip("'")
    if "secret_key" not in data:
        die("config.yaml missing 'secret_key'")
    return data


# ---------------------------------------------------------------------------
# db
# ---------------------------------------------------------------------------
def db_connect():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS ledger (
            id          TEXT PRIMARY KEY,
            name        TEXT NOT NULL,
            email       TEXT NOT NULL,
            company     TEXT,
            issued_at   TEXT NOT NULL,
            mac         TEXT NOT NULL,
            file_path   TEXT,
            sha256      TEXT
        )
    """)
    return conn


# ---------------------------------------------------------------------------
# crypto
# ---------------------------------------------------------------------------
def hmac_for(secret: str, email: str) -> tuple[str, str]:
    """Return (short_id, full_hex_mac) for an email under `secret`."""
    mac = hmac.new(secret.encode(), email.strip().lower().encode(),
                   hashlib.sha256).hexdigest()
    return mac[:8].upper(), mac


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# LSB steganography (for cover emblem)
# ---------------------------------------------------------------------------
def _str_to_bits(s: str) -> list[int]:
    bits = []
    data = s.encode("utf-8")
    # 16-bit length prefix (up to 65535 bytes — plenty for IDs)
    length = len(data)
    for i in range(16):
        bits.append((length >> (15 - i)) & 1)
    for byte in data:
        for i in range(8):
            bits.append((byte >> (7 - i)) & 1)
    return bits


def _bits_to_str(bits: list[int]) -> str | None:
    if len(bits) < 16:
        return None
    length = 0
    for b in bits[:16]:
        length = (length << 1) | b
    if length <= 0 or length > 4096:  # sanity
        return None
    needed = 16 + length * 8
    if len(bits) < needed:
        return None
    out = bytearray()
    for i in range(16, needed, 8):
        byte = 0
        for j in range(8):
            byte = (byte << 1) | bits[i + j]
        out.append(byte)
    try:
        return out.decode("utf-8")
    except UnicodeDecodeError:
        return None


def lsb_encode(src_png: Path, message: str, dst_png: Path) -> None:
    img = Image.open(src_png).convert("RGB")
    w, h = img.size
    pixels = img.load()
    bits = _str_to_bits(message)
    capacity = w * h * 3
    if len(bits) > capacity:
        raise ValueError(f"message too large: need {len(bits)} bits, have {capacity}")
    idx = 0
    for y in range(h):
        for x in range(w):
            if idx >= len(bits):
                img.save(dst_png, "PNG")
                return
            r, g, b = pixels[x, y]
            if idx < len(bits): r = (r & ~1) | bits[idx]; idx += 1
            if idx < len(bits): g = (g & ~1) | bits[idx]; idx += 1
            if idx < len(bits): b = (b & ~1) | bits[idx]; idx += 1
            pixels[x, y] = (r, g, b)
    img.save(dst_png, "PNG")


def lsb_decode(png_path: Path, max_bytes: int = 512) -> str | None:
    try:
        img = Image.open(png_path).convert("RGB")
    except Exception:
        return None
    w, h = img.size
    pixels = img.load()
    bits = []
    limit = 16 + max_bytes * 8
    for y in range(h):
        for x in range(w):
            r, g, b = pixels[x, y]
            bits.append(r & 1); bits.append(g & 1); bits.append(b & 1)
            if len(bits) >= limit:
                break
        if len(bits) >= limit:
            break
    return _bits_to_str(bits)


# ---------------------------------------------------------------------------
# DOCX manipulation helpers
# ---------------------------------------------------------------------------
def set_run(run, *, size=None, bold=None, italic=None, color=None, name=None):
    if name is not None: run.font.name = name
    if size is not None: run.font.size = Pt(size)
    if bold is not None: run.font.bold = bold
    if italic is not None: run.font.italic = italic
    if color is not None: run.font.color.rgb = color


def rewrite_footer(doc: Document, recipient_line: str):
    """Replace footer text. Keeps the original first line, appends recipient line."""
    SLATE = RGBColor(0x45, 0x52, 0x6C)
    CRIMSON = RGBColor(0x8E, 0x1B, 0x2C)
    for section in doc.sections:
        footer = section.footer
        # clear
        for p in list(footer.paragraphs):
            p.clear()
        # line 1 — base
        p1 = footer.paragraphs[0]
        p1.alignment = WD_ALIGN_PARAGRAPH.CENTER
        r = p1.add_run("© 2026 TASAF Working Group  ·  Page ")
        set_run(r, size=8.5, color=SLATE)
        fld = OxmlElement("w:fldSimple")
        fld.set(qn("w:instr"), " PAGE \\* MERGEFORMAT ")
        t = OxmlElement("w:t"); t.text = "1"
        rr = OxmlElement("w:r"); rr.append(t); fld.append(rr)
        p1._p.append(fld)
        r2 = p1.add_run(" of ")
        set_run(r2, size=8.5, color=SLATE)
        fld2 = OxmlElement("w:fldSimple")
        fld2.set(qn("w:instr"), " NUMPAGES \\* MERGEFORMAT ")
        t2 = OxmlElement("w:t"); t2.text = "1"
        rr2 = OxmlElement("w:r"); rr2.append(t2); fld2.append(rr2)
        p1._p.append(fld2)
        # line 2 — recipient
        p2 = footer.add_paragraph()
        p2.alignment = WD_ALIGN_PARAGRAPH.CENTER
        r3 = p2.add_run(recipient_line)
        set_run(r3, size=8.5, bold=True, color=CRIMSON)


def add_invisible_hmac(doc: Document, mac_hex: str):
    """Append a white-on-white paragraph with the HMAC. Invisible in reading,
    but survives re-export via PDF text extraction."""
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(0)
    r = p.add_run(f"{MARKER_TAG}:{mac_hex}")
    r.font.size = Pt(1)
    r.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)


def replace_emblem_image(docx_path: Path, new_image: Path):
    """Replace the first image in a docx with new_image (by file replacement
    inside the zip)."""
    tmp = docx_path.with_suffix(".tmp.docx")
    found = None
    with zipfile.ZipFile(docx_path, "r") as zin:
        for name in zin.namelist():
            if name.startswith("word/media/"):
                found = name
                break
    if not found:
        return False
    with zipfile.ZipFile(docx_path, "r") as zin, \
         zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as zout:
        for item in zin.infolist():
            if item.filename == found:
                zout.writestr(item, new_image.read_bytes())
            else:
                zout.writestr(item, zin.read(item.filename))
    tmp.replace(docx_path)
    return True


def extract_first_image(docx_path: Path, out_path: Path) -> bool:
    with zipfile.ZipFile(docx_path, "r") as z:
        for name in z.namelist():
            if name.startswith("word/media/"):
                out_path.write_bytes(z.read(name))
                return True
    return False


# ---------------------------------------------------------------------------
# PDF conversion + encryption
# ---------------------------------------------------------------------------
def docx_to_pdf(docx_path: Path, out_dir: Path) -> Path:
    """Convert DOCX → PDF losslessly, so embedded PNGs keep their LSB bits."""
    out_dir.mkdir(parents=True, exist_ok=True)
    # LibreOffice JSON-filter options: force lossless image export, no downsampling
    filter_opts = (
        'pdf:writer_pdf_Export:'
        '{"UseLosslessCompression":{"type":"boolean","value":"true"},'
        '"ReduceImageResolution":{"type":"boolean","value":"false"},'
        '"MaxImageResolution":{"type":"long","value":"1200"}}'
    )
    subprocess.run([
        "libreoffice", "--headless",
        "--convert-to", filter_opts,
        "--outdir", str(out_dir),
        str(docx_path),
    ], check=True, timeout=180,
       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return out_dir / (docx_path.stem + ".pdf")


def set_pdf_metadata(pdf_path: Path, meta: dict):
    """Inject custom keys into PDF /Info dict via pypdf."""
    from pypdf import PdfReader, PdfWriter
    r = PdfReader(str(pdf_path))
    w = PdfWriter(clone_from=r)
    existing = dict(r.metadata) if r.metadata else {}
    existing.update({f"/{k}": v for k, v in meta.items()})
    w.add_metadata(existing)
    tmp = pdf_path.with_suffix(".meta.pdf")
    with open(tmp, "wb") as f:
        w.write(f)
    tmp.replace(pdf_path)


def encrypt_pdf(pdf_path: Path, out_path: Path, owner_pw: str):
    subprocess.run([
        "qpdf", "--encrypt", "", owner_pw, "256",
        "--print=low", "--modify=none", "--extract=n",
        "--annotate=n", "--assemble=n", "--form=n",
        "--", str(pdf_path), str(out_path),
    ], check=True)


def pdf_extract_text(pdf_path: Path) -> str:
    from pypdf import PdfReader
    try:
        r = PdfReader(str(pdf_path))
        return "\n".join(page.extract_text() or "" for page in r.pages)
    except Exception:
        return ""


def pdf_read_metadata(pdf_path: Path) -> dict:
    from pypdf import PdfReader
    try:
        r = PdfReader(str(pdf_path))
        if not r.metadata:
            return {}
        return {k.lstrip("/"): v for k, v in r.metadata.items()}
    except Exception:
        return {}


def pdf_extract_images(pdf_path: Path, out_dir: Path) -> list[Path]:
    from pypdf import PdfReader
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = []
    try:
        r = PdfReader(str(pdf_path))
    except Exception:
        return paths
    for page_idx, page in enumerate(r.pages):
        try:
            for img_idx, img in enumerate(page.images):
                name = f"p{page_idx:03d}_i{img_idx:02d}_{img.name}"
                name = name.replace("/", "_")
                out = out_dir / name
                with open(out, "wb") as f:
                    f.write(img.data)
                paths.append(out)
        except Exception:
            continue
    return paths


# ---------------------------------------------------------------------------
# subcommands
# ---------------------------------------------------------------------------
def cmd_init(args):
    if CONFIG_PATH.exists() and not args.force:
        die(f"config already exists: {CONFIG_PATH}  (use --force to overwrite)")
    key = secrets.token_urlsafe(48)
    CONFIG_PATH.write_text(
        f"# leaktrace configuration\n"
        f"# KEEP THIS FILE PRIVATE — losing the secret_key breaks attribution.\n"
        f"secret_key: \"{key}\"\n"
        f"issuer: \"TASAF Working Group\"\n"
    )
    CONFIG_PATH.chmod(0o600)
    db_connect().close()  # creates ledger.db
    print(f"✓ Generated {CONFIG_PATH}")
    print(f"✓ Initialised {DB_PATH}")
    print(f"  Keep {CONFIG_PATH.name} OFFLINE — never commit it.")


def cmd_issue(args):
    cfg = load_config()
    secret = cfg["secret_key"]
    issuer = cfg.get("issuer", "Issuer")

    template = Path(args.template).expanduser().resolve()
    if not template.exists():
        die(f"template not found: {template}")
    recipients_csv = Path(args.recipients).expanduser().resolve()
    if not recipients_csv.exists():
        die(f"recipients CSV not found: {recipients_csv}")

    # Extract the first image from the master to use as emblem base
    emblem_base = ROOT / "master" / "emblem_base.png"
    emblem_base.parent.mkdir(parents=True, exist_ok=True)
    if not extract_first_image(template, emblem_base):
        die("template has no embedded images — cannot LSB-mark the emblem")

    issued_dir = Path(args.out or ISSUED_DIR).expanduser().resolve()
    issued_dir.mkdir(parents=True, exist_ok=True)

    with open(recipients_csv, newline="") as f:
        rows = list(csv.DictReader(f))

    required = {"name", "email"}
    if not rows or not required.issubset(rows[0]):
        die(f"recipients CSV must have columns: name,email [,company]")

    conn = db_connect()
    print(f"Issuing {len(rows)} copies…\n")
    for row in rows:
        name = row["name"].strip()
        email = row["email"].strip()
        company = (row.get("company") or "").strip()
        short_id, mac = hmac_for(secret, email)
        now = datetime.now(timezone.utc).isoformat()

        # skip if already issued (same email)
        cur = conn.execute("SELECT id FROM ledger WHERE id = ?", (short_id,))
        if cur.fetchone() and not args.force:
            print(f"  SKIP  {short_id}  {name:<25}  (already in ledger)")
            continue

        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            work_docx = td / f"TASAF_{short_id}.docx"
            shutil.copy2(template, work_docx)

            # 1. LSB-marked emblem
            marked_emblem = td / "emblem.png"
            lsb_encode(emblem_base, f"{MARKER_TAG}:{short_id}:{mac[:32]}",
                       marked_emblem)
            replace_emblem_image(work_docx, marked_emblem)

            # 2. Footer + invisible HMAC + metadata
            doc = Document(str(work_docx))
            recip_line = f"Issued to: {name}  ·  {company or '—'}  ·  #{short_id}"
            rewrite_footer(doc, recip_line)
            add_invisible_hmac(doc, mac)

            cp = doc.core_properties
            cp.keywords = (cp.keywords or "") + f" | leaktrace:{short_id}"
            cp.comments = (f"Issued by {issuer} to {name} <{email}> at {now}. "
                           "Uniquely watermarked for leak attribution.")
            doc.save(str(work_docx))

            # 3. → PDF
            pdf_tmp = docx_to_pdf(work_docx, td / "pdfstage")

            # 4. metadata on the PDF itself
            set_pdf_metadata(pdf_tmp, {
                "LeaktraceId": short_id,
                "LeaktraceIssuedAt": now,
                "LeaktraceIssuer": issuer,
                "Keywords": f"leaktrace:{short_id}",
            })

            # 5. encrypt
            final = issued_dir / f"TASAF_v1.1_{short_id}.pdf"
            owner_pw = "lt-" + secrets.token_urlsafe(16)
            encrypt_pdf(pdf_tmp, final, owner_pw)

            digest = sha256_file(final)

            conn.execute("""
                INSERT OR REPLACE INTO ledger
                (id, name, email, company, issued_at, mac, file_path, sha256)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (short_id, name, email, company, now, mac,
                  str(final), digest))
            conn.commit()
            print(f"  OK    {short_id}  {name:<25}  → {final.name}")

    conn.close()
    print(f"\n✓ {len(rows)} copies processed → {issued_dir}")


def cmd_attribute(args):
    suspect = Path(args.file).expanduser().resolve()
    if not suspect.exists():
        die(f"file not found: {suspect}")

    conn = db_connect()
    findings = []

    # A) whole-file hash
    digest = sha256_file(suspect)
    row = conn.execute(
        "SELECT id,name,email,company,issued_at FROM ledger WHERE sha256 = ?",
        (digest,)).fetchone()
    if row:
        findings.append(("file SHA-256 match", row, 1.0))

    # B) PDF metadata
    meta = pdf_read_metadata(suspect) if suspect.suffix.lower() == ".pdf" else {}
    lt_id = meta.get("LeaktraceId")
    if lt_id:
        row = conn.execute(
            "SELECT id,name,email,company,issued_at FROM ledger WHERE id = ?",
            (lt_id,)).fetchone()
        findings.append(("PDF metadata (LeaktraceId)", row, 0.95))

    # C) invisible text watermark (MARKER_TAG:<mac>)
    text = pdf_extract_text(suspect) if suspect.suffix.lower() == ".pdf" else ""
    if MARKER_TAG + ":" in text:
        fragment = text.split(MARKER_TAG + ":", 1)[1][:64].strip().split()[0]
        # fragment should be 64-hex MAC
        fragment = "".join(c for c in fragment if c in "0123456789abcdef")[:64]
        row = conn.execute(
            "SELECT id,name,email,company,issued_at FROM ledger WHERE mac = ?",
            (fragment,)).fetchone()
        findings.append(("invisible HMAC in body text", row, 0.90))

    # D) visible footer ID (#XXXXXXXX)
    import re
    m = re.search(r"Issued to:.*?#([A-F0-9]{8})", text)
    if m:
        fid = m.group(1)
        row = conn.execute(
            "SELECT id,name,email,company,issued_at FROM ledger WHERE id = ?",
            (fid,)).fetchone()
        findings.append(("visible footer ID", row, 0.85))

    # E) LSB scan of any embedded images
    if suspect.suffix.lower() == ".pdf":
        with tempfile.TemporaryDirectory() as td:
            imgs = pdf_extract_images(suspect, Path(td))
            for p in imgs:
                payload = lsb_decode(p)
                if payload and payload.startswith(MARKER_TAG + ":"):
                    parts = payload.split(":")
                    if len(parts) >= 2:
                        fid = parts[1]
                        row = conn.execute(
                            "SELECT id,name,email,company,issued_at "
                            "FROM ledger WHERE id = ?", (fid,)).fetchone()
                        findings.append(
                            (f"LSB watermark in image {p.name}", row, 0.80))
                        break

    conn.close()

    # report
    print(f"\nAttributing: {suspect.name}")
    print(f"Size:        {suspect.stat().st_size/1024:.1f} KB")
    print(f"SHA-256:     {digest}")
    print("-" * 72)
    if not findings:
        print("  ✗ NO MATCH — file is not in the ledger, and no leaktrace "
              "markers were detected.")
        print("    Possible reasons:")
        print("      • File pre-dates leaktrace issuance")
        print("      • All markers were stripped (re-export, OCR, retyping)")
        print("      • Wrong secret_key in config.yaml")
        print("      • File was never issued by this instance")
        return

    uniq = {}
    for layer, row, conf in findings:
        if row:
            uniq.setdefault(row[0], (row, []))
            uniq[row[0]][1].append((layer, conf))

    for rid, (row, layers) in uniq.items():
        confidence = 1 - (1 - max(c for _, c in layers))  # highest wins
        if len(layers) > 1:
            # independent corroboration → push toward 1.0
            misses = [1 - c for _, c in layers]
            combined = 1
            for m in misses:
                combined *= m
            confidence = 1 - combined
        print(f"\n  ✓ MATCH — {row[1]}  <{row[2]}>"
              f"{'  (' + row[3] + ')' if row[3] else ''}")
        print(f"    Recipient ID : #{row[0]}")
        print(f"    Issued       : {row[4]}")
        print(f"    Confidence   : {confidence*100:.1f}%  "
              f"({len(layers)} independent marker{'s' if len(layers)>1 else ''})")
        for layer, conf in layers:
            print(f"       · {layer}")


def cmd_ledger(args):
    conn = db_connect()
    if args.show:
        row = conn.execute("SELECT * FROM ledger WHERE id = ?",
                           (args.show.upper(),)).fetchone()
        if not row:
            die(f"not found: {args.show}")
        cols = [d[0] for d in conn.execute(
            "SELECT * FROM ledger LIMIT 0").description]
        for c, v in zip(cols, row):
            print(f"  {c:<12} {v}")
        return
    if args.remove:
        n = conn.execute("DELETE FROM ledger WHERE id = ?",
                         (args.remove.upper(),)).rowcount
        conn.commit()
        print(f"removed {n} row(s)")
        return
    # default: list
    rows = conn.execute(
        "SELECT id, name, email, company, issued_at FROM ledger "
        "ORDER BY issued_at DESC").fetchall()
    if not rows:
        print("ledger is empty")
        return
    print(f"{'ID':<10} {'NAME':<22} {'COMPANY':<18} {'EMAIL':<28} ISSUED")
    print("-" * 100)
    for r in rows:
        print(f"#{r[0]:<9} {(r[1] or '')[:22]:<22} "
              f"{(r[3] or '')[:18]:<18} {(r[2] or '')[:28]:<28} {r[4][:19]}")


# ---------------------------------------------------------------------------
# entry
# ---------------------------------------------------------------------------
def die(msg: str, code: int = 1):
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(code)


def main():
    p = argparse.ArgumentParser(prog="leaktrace",
        description="Per-recipient document watermarking + forensic attribution.")
    p.add_argument("--version", action="version", version=f"leaktrace {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init", help="generate secret key + ledger")
    s.add_argument("--force", action="store_true", help="overwrite existing config")
    s.set_defaults(func=cmd_init)

    s = sub.add_parser("issue", help="generate per-recipient PDFs")
    s.add_argument("template", help="master DOCX to personalise")
    s.add_argument("recipients", help="CSV with columns: name,email,company")
    s.add_argument("--out", help="output dir (default: ./issued)")
    s.add_argument("--force", action="store_true",
                   help="re-issue even if recipient already in ledger")
    s.set_defaults(func=cmd_issue)

    s = sub.add_parser("attribute", help="identify the source of a leaked file")
    s.add_argument("file", help="suspect PDF")
    s.set_defaults(func=cmd_attribute)

    s = sub.add_parser("ledger", help="list/inspect the ledger")
    s.add_argument("--show", metavar="ID", help="show one entry")
    s.add_argument("--remove", metavar="ID", help="delete an entry")
    s.set_defaults(func=cmd_ledger)

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
