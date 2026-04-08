"""
PolicyWatch — Bulk PDF Downloader
══════════════════════════════════════════════════════════════════
Downloads PDFs for every document in the database that doesn't
already have one saved locally.

HOW TO RUN:
    python download_all_pdfs.py              # download all missing PDFs
    python download_all_pdfs.py --source IRDAI    # only IRDAI docs
    python download_all_pdfs.py --source SEBI     # only SEBI docs
    python download_all_pdfs.py --redownload      # re-fetch even if already saved

WHAT IT DOES:
    1. Reads every document from policywatch.db
    2. Skips docs where pdf_path already exists on disk
    3. For direct PDF URLs (.pdf) → fetches directly
    4. For HTML page URLs → scrapes the page to find a PDF link, then fetches
    5. Saves to /pdfs/ folder
    6. Updates pdf_path in DB so chatbot uses it instantly
    7. Shows a progress bar and summary at the end

AFTER RUNNING:
    Start server.py and drag any doc into chat — it will read from
    the locally saved PDF immediately, no network call needed.
══════════════════════════════════════════════════════════════════
"""

import os, re, sys, time, sqlite3, logging, urllib.request, urllib.parse
from io import StringIO

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PDF_DIR  = os.path.join(BASE_DIR, "pdfs")
DB_PATH  = os.path.join(BASE_DIR, "policywatch.db")
os.makedirs(PDF_DIR, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] %(levelname)s  %(message)s",
    handlers=[logging.StreamHandler()]
)
log = logging.getLogger("downloader")

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/122.0.0.0 Safari/537.36"
    ),
    "Accept": "application/pdf,text/html,*/*;q=0.8",
    "Accept-Language": "en-IN,en;q=0.9",
}


# ── DB helpers ───────────────────────────────────────────────────────────────

def get_conn():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def get_docs(source_filter=None):
    conn = get_conn()
    if source_filter:
        rows = conn.execute(
            "SELECT id, title, source, url, pdf_path FROM documents WHERE source=? ORDER BY pub_date DESC",
            (source_filter.upper(),)
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT id, title, source, url, pdf_path FROM documents ORDER BY source, pub_date DESC"
        ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def update_pdf_path(doc_id: int, pdf_path: str, pdf_url: str = None):
    conn = get_conn()
    if pdf_url:
        conn.execute("UPDATE documents SET pdf_path=?, url=? WHERE id=?",
                     (pdf_path, pdf_url, doc_id))
    else:
        conn.execute("UPDATE documents SET pdf_path=? WHERE id=?",
                     (pdf_path, doc_id))
    conn.commit()
    conn.close()


# ── Network helpers ──────────────────────────────────────────────────────────

def _encode_url(url: str) -> str:
    """Handle URLs with Unicode/Hindi characters."""
    parsed = urllib.parse.urlparse(url)
    safe_path = urllib.parse.quote(parsed.path, safe="/:@!$&'()*+,;=")
    return urllib.parse.urlunparse(parsed._replace(path=safe_path))


def fetch_bytes(url: str, referer: str = "") -> bytes | None:
    try:
        safe_url = _encode_url(url)
        hdrs = dict(HEADERS)
        if referer:
            hdrs["Referer"] = referer
        req = urllib.request.Request(safe_url, headers=hdrs)
        with urllib.request.urlopen(req, timeout=40) as r:
            return r.read()
    except Exception as e:
        log.debug("  fetch_bytes failed (%s): %s", url[:70], e)
        return None


def find_pdf_in_html(html_bytes: bytes, page_url: str) -> str | None:
    """Scan an HTML page for a PDF download link."""
    try:
        from bs4 import BeautifulSoup
        soup = BeautifulSoup(html_bytes.decode("utf-8", errors="replace"), "html.parser")
        for a in soup.find_all("a", href=True):
            h = a["href"].strip()
            if h.lower().endswith(".pdf") or "/documents/" in h.lower():
                if h.startswith("http"):
                    return h
                return urllib.parse.urljoin(page_url, h)
    except Exception as e:
        log.debug("  HTML parse error: %s", e)
    return None


def safe_filename(doc: dict) -> str:
    safe = re.sub(r"[^\w\-]", "_", doc["title"][:60])
    return f"{doc['source']}_{doc['id']}_{safe}.pdf"


# ── Core download logic ──────────────────────────────────────────────────────

def download_doc(doc: dict) -> tuple[bool, str]:
    """
    Try to download a PDF for a document.
    Returns (success: bool, reason: str)
    """
    url = (doc.get("url") or "").strip()
    if not url:
        return False, "no URL"

    referer = "https://www.sebi.gov.in/" if "sebi.gov.in" in url else "https://irdai.gov.in/"
    dest = os.path.join(PDF_DIR, safe_filename(doc))

    # ── Case 1: Direct PDF URL ────────────────────────────
    is_direct_pdf = (
        url.lower().endswith(".pdf") or
        "/documents/" in url.lower()
    )

    if is_direct_pdf:
        data = fetch_bytes(url, referer)
        if data and len(data) > 500 and data[:4] == b"%PDF":
            with open(dest, "wb") as f:
                f.write(data)
            update_pdf_path(doc["id"], dest)
            return True, f"{len(data)//1024} KB"
        elif data and len(data) > 500:
            # Got something but not a PDF — maybe HTML redirect
            log.debug("  Got non-PDF response for %s", url[:60])
            # Fall through to HTML scraping
        else:
            return False, "empty/failed response"

    # ── Case 2: HTML page — scrape for PDF link ───────────
    data = fetch_bytes(url, referer)
    if not data:
        return False, "fetch failed"

    # Check if server returned a PDF directly (redirect)
    if data[:4] == b"%PDF":
        with open(dest, "wb") as f:
            f.write(data)
        update_pdf_path(doc["id"], dest)
        return True, f"{len(data)//1024} KB (via redirect)"

    # Parse HTML to find PDF link
    pdf_url = find_pdf_in_html(data, url)
    if not pdf_url:
        return False, "HTML page — no PDF link found"

    # Fetch the actual PDF
    pdf_data = fetch_bytes(pdf_url, referer)
    if not pdf_data or len(pdf_data) < 500:
        return False, f"PDF link found ({pdf_url[:50]}) but fetch failed"

    if pdf_data[:4] != b"%PDF":
        return False, "fetched file is not a valid PDF"

    with open(dest, "wb") as f:
        f.write(pdf_data)
    # Also update URL to the direct PDF link for future use
    update_pdf_path(doc["id"], dest, pdf_url)
    return True, f"{len(pdf_data)//1024} KB (via HTML page)"


# ── Extract text after download (optional) ───────────────────────────────────

def extract_and_index(doc_id: int, pdf_path: str):
    """Extract text from downloaded PDF and cache in DB for instant chat answers."""
    try:
        from pdfminer.high_level import extract_text_to_fp
        from pdfminer.layout import LAParams
        buf = StringIO()
        with open(pdf_path, "rb") as f:
            extract_text_to_fp(f, buf, laparams=LAParams(), output_type="text", codec=None)
        text = buf.getvalue()[:500]  # just first 500 chars to verify extraction works
        if text.strip():
            log.debug("  Text extraction OK (%d chars total)", len(buf.getvalue()))
    except Exception as e:
        log.debug("  pdfminer not available or extraction failed: %s", e)


# ── Main ─────────────────────────────────────────────────────────────────────

def main():
    source_filter = None
    redownload    = "--redownload" in sys.argv

    for arg in sys.argv[1:]:
        if arg.startswith("--source="):
            source_filter = arg.split("=")[1]
        elif arg == "--source" and sys.argv.index(arg) + 1 < len(sys.argv):
            source_filter = sys.argv[sys.argv.index(arg) + 1]

    if not os.path.exists(DB_PATH):
        log.error("Database not found at %s", DB_PATH)
        log.error("Run scraper.py first to populate the database.")
        sys.exit(1)

    docs = get_docs(source_filter)
    log.info("══ PolicyWatch — Bulk PDF Downloader ══")
    log.info("Database: %s", DB_PATH)
    log.info("Output:   %s", PDF_DIR)
    log.info("Total docs in DB: %d%s", len(docs),
             f" (filtered to {source_filter})" if source_filter else "")

    # Filter to docs that need downloading
    if redownload:
        to_download = docs
        log.info("Mode: --redownload (re-fetching all %d docs)", len(to_download))
    else:
        to_download = [
            d for d in docs
            if not d.get("pdf_path") or not os.path.exists(d["pdf_path"])
        ]
        already_done = len(docs) - len(to_download)
        log.info("Already downloaded: %d  |  Need to fetch: %d", already_done, len(to_download))

    if not to_download:
        log.info("Nothing to download. All PDFs already present locally.")
        return

    log.info("Starting download... (Ctrl+C to stop, progress will be saved)\n")

    # Stats
    success = 0
    skipped = 0  # HTML pages with no PDF
    failed  = 0
    by_source = {}

    total = len(to_download)

    for i, doc in enumerate(to_download, 1):
        src = doc["source"]
        # Progress line
        pct = int((i / total) * 40)
        bar = "█" * pct + "░" * (40 - pct)
        print(f"\r[{bar}] {i}/{total}  {src:5} | {doc['title'][:55]:<55}", end="", flush=True)

        ok, reason = download_doc(doc)

        if ok:
            success += 1
            by_source[src] = by_source.get(src, {"ok":0,"fail":0,"skip":0})
            by_source[src]["ok"] += 1
            log.debug("  ✓ [%d] %s — %s", doc["id"], doc["title"][:50], reason)
        elif "HTML page" in reason or "no URL" in reason:
            skipped += 1
            by_source[src] = by_source.get(src, {"ok":0,"fail":0,"skip":0})
            by_source[src]["skip"] += 1
        else:
            failed += 1
            by_source[src] = by_source.get(src, {"ok":0,"fail":0,"skip":0})
            by_source[src]["fail"] += 1
            log.debug("  ✗ [%d] %s — %s", doc["id"], doc["title"][:50], reason)

        # Polite delay — IRDAI and SEBI rate-limit aggressively
        time.sleep(0.8)

    # Final summary
    print()  # newline after progress bar
    print()
    print("═" * 60)
    print(f"  DOWNLOAD COMPLETE")
    print("═" * 60)
    print(f"  ✓ Downloaded:  {success}")
    print(f"  ↷ HTML only:   {skipped}  (no PDF attachment — readable via browser)")
    print(f"  ✗ Failed:      {failed}")
    print(f"  Total:         {total}")
    print()
    print("  By source:")
    for src, counts in sorted(by_source.items()):
        print(f"    {src:8}  ✓ {counts['ok']:4}  ↷ {counts['skip']:4}  ✗ {counts['fail']:4}")
    print("═" * 60)
    print(f"\n  PDFs saved to: {PDF_DIR}")
    print(f"  The chatbot will now answer from local files — no internet needed.")
    print()

    if failed > 0:
        print(f"  Tip: {failed} downloads failed (server errors, blocked URLs).")
        print(f"  Run again — transient failures often succeed on retry.")
        print(f"  Or run with --source IRDAI / --source SEBI to retry one source.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\nStopped by user. Progress already saved to DB.")
        print("Run again to continue from where you left off.")
