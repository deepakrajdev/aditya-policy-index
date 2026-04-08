"""
PolicyWatch — Scraper v5
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

IRDAI REAL STRUCTURE (confirmed from live site inspection):
  Table: <table class="table table-bordered table-hover table-striped">
  Columns: Archive/Non-Archive | Short Description | Last Updated | Sub Title | Reference No | Documents
  Date cell (col 3): DD-MM-YYYY  e.g. "28-01-2026"
  Title: col 2 "Short Description" — contains Hindi + English
  Reference No: col 5 — e.g. "IRDAI/REIN/ORD/RIN/18/1/2026"
  PDF link: last cell, <a href="/documents/{id}/{uuid}/{filename}.pdf">
  Pagination: portlet params with cur=1, cur=2 etc — but delta/start also works

SEBI REAL STRUCTURE (confirmed):
  Table rows: <td>Jun 25, 2025</td> <td><a href="/legal/...pdf">Title</a></td>
  Date format: "Jun 25, 2025"
  PDF link: relative path starting /legal/

RUN:
  python scraper.py                 # scrape all, no PDF download
  python scraper.py --download      # with PDF download
  python scraper.py --since=2023    # only 2023+
"""

import os, re, time, hashlib, sqlite3, logging, datetime, urllib.request, urllib.parse
from io import StringIO
from bs4 import BeautifulSoup

try:
    from pdfminer.high_level import extract_text_to_fp
    from pdfminer.layout import LAParams
    PDFMINER_OK = True
except ImportError:
    PDFMINER_OK = False

logging.basicConfig(level=logging.INFO,
    format="[%(asctime)s] %(levelname)s %(message)s",
    handlers=[logging.StreamHandler()])
log = logging.getLogger("scraper")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PDF_DIR  = os.path.join(BASE_DIR, "pdfs")
DB_PATH  = os.path.join(BASE_DIR, "policywatch.db")
os.makedirs(PDF_DIR, exist_ok=True)

SINCE_DATE = "2020-01-01"

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/122.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-IN,en;q=0.9,hi;q=0.8",
    "Connection": "keep-alive",
}

MONTHS = {
    "jan":1,"january":1,"feb":2,"february":2,"mar":3,"march":3,
    "apr":4,"april":4,"may":5,"jun":6,"june":6,
    "jul":7,"july":7,"aug":8,"august":8,"sep":9,"september":9,
    "oct":10,"october":10,"nov":11,"november":11,"dec":12,"december":12,
}

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# IMPACT SCORING
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
IMPACT_RULES = [
    (r"master\s+circular",                          "High",   "Master Circular — sweeping compliance directive"),
    (r"surrender\s*value|ssv\b|gsv\b",              "High",   "Surrender value — direct product impact"),
    (r"policyholder.{0,25}(interest|protect|right)", "High",  "Policyholder protection — mandatory compliance"),
    (r"expenses?\s+of\s+management|eom\b",           "High",  "EoM regulations — commission & cost caps"),
    (r"commission\b.{0,40}(regulat|circular|limit)", "High",  "Commission limits — agent/broker payouts"),
    (r"rural\s+(obligat|sector)|social\s+sector",    "High",  "Rural/Social sector — statutory obligation"),
    (r"\bulip\b|unit.linked\s+insurance",            "High",  "ULIP product regulations"),
    (r"life\s+insurance\s+product",                  "High",  "Life insurance product regulations"),
    (r"anti.?money\s*launder|aml\b|cft\b|pmla",     "High",  "AML/CFT — mandatory compliance"),
    (r"insurance\s+products?\s+regulat",             "High",  "Insurance Products Regulations"),
    (r"non.linked|linked\s+insurance",               "High",  "Linked/Non-linked product classification"),
    (r"bima\s+(sugam|vistaar|vahak)",                "High",  "Bima Trinity — major IRDAI initiative"),
    (r"insurance\s+amendm",                          "High",  "Insurance Act Amendment"),
    (r"health\s+insurance",                          "Medium","Health insurance operations"),
    (r"reinsurance",                                 "Medium","Reinsurance arrangements"),
    (r"investment\s+(guideline|regulat|pattern)",    "Medium","Investment guidelines"),
    (r"actuarial|appointed\s+actuary",               "Medium","Actuarial / appointed actuary"),
    (r"bancassurance|corporate\s+agent",             "Medium","Distribution channel rules"),
    (r"annual\s+return|submission\s+of\s+return",    "Medium","Statutory returns"),
    (r"disclosure|transparency\s+norms",             "Medium","Disclosure norms"),
    (r"grievance|complaint\s+redress",               "Medium","Grievance redressal"),
    (r"\bkyc\b|know\s+your\s+customer",              "Medium","KYC requirements"),
    (r"solvency\s+margin|solvency\s+ratio",          "Medium","Solvency requirements"),
    (r"corporate\s+governance",                      "Medium","Corporate governance"),
    (r"insurance\s+broker|intermediar",              "Medium","Broker/intermediary regulations"),
    (r"risk\s+management",                           "Medium","Risk management guidelines"),
]

CATEGORY_RULES = [
    (r"master\s+circular",   "Master Circular"),
    (r"master\s+direction",  "Master Direction"),
    (r"circular",            "Circular"),
    (r"notification",        "Notification"),
    (r"regulat",             "Regulation"),
    (r"gazette",             "Gazette Notification"),
    (r"\bact\b",             "Act"),
    (r"\brule[s]?\b",        "Rules"),
    (r"\border\b",           "Order"),
    (r"guideline|advisory",  "Guidelines"),
    (r"aml|anti.?money|cft", "AML/CFT"),
    (r"\bnotice\b",          "Notice"),
    (r"amendment",           "Amendment"),
]

def classify_category(text: str) -> str:
    t = text.lower()
    for pat, cat in CATEGORY_RULES:
        if re.search(pat, t):
            return cat
    return "Notification"

def classify_impact(title: str, pdf_text: str = "") -> tuple:
    combined = (title + " " + pdf_text[:3000]).lower()
    for pat, level, reason in IMPACT_RULES:
        if re.search(pat, combined, re.IGNORECASE):
            return level, reason
    return "Low", "General regulatory information"


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# DATE PARSING
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def parse_date(raw: str) -> str:
    if not raw:
        return ""
    s = raw.strip()

    # ISO already: 2024-03-15
    m = re.search(r"\b(20\d{2})-(\d{2})-(\d{2})\b", s)
    if m:
        return m.group(0)

    # DD-MM-YYYY  or DD/MM/YYYY  (IRDAI standard)
    m = re.search(r"\b(\d{1,2})[/\-\.](\d{1,2})[/\-\.](20\d{2})\b", s)
    if m:
        try:
            return datetime.date(int(m.group(3)), int(m.group(2)), int(m.group(1))).isoformat()
        except ValueError:
            pass

    # Mon DD, YYYY  (SEBI standard: "Jun 25, 2025")
    m = re.search(r"\b([A-Za-z]{3,9})\s+(\d{1,2}),?\s+(20\d{2})\b", s)
    if m:
        mon = m.group(1).lower()[:3]
        if mon in MONTHS:
            try:
                return datetime.date(int(m.group(3)), MONTHS[mon], int(m.group(2))).isoformat()
            except ValueError:
                pass

    # DD Mon YYYY  e.g. "15 Jun 2024"
    m = re.search(r"\b(\d{1,2})(?:st|nd|rd|th)?[\s\-]([A-Za-z]{3,9})[\s\-](20\d{2})\b", s)
    if m:
        mon = m.group(2).lower()[:3]
        if mon in MONTHS:
            try:
                return datetime.date(int(m.group(3)), MONTHS[mon], int(m.group(1))).isoformat()
            except ValueError:
                pass

    # Mon YYYY — e.g. "January 2025" → stored as "2025-01" (no fake day)
    m = re.search(r"\b([A-Za-z]{3,9})\s+(20\d{2})\b", s)
    if m:
        mon = m.group(1).lower()[:3]
        if mon in MONTHS:
            return f"{m.group(2)}-{MONTHS[mon]:02d}"

    # YYYY only — store as "2025" (display layer shows just the year)
    m = re.search(r"\b(20\d{2})\b", s)
    if m:
        return m.group(1)

    return ""

def date_from_url(url: str) -> str:
    # /YYYY/MM/DD/ in path
    m = re.search(r"/(20\d{2})/(\d{2})/(\d{2})/", url)
    if m:
        try:
            return datetime.date(int(m.group(1)), int(m.group(2)), int(m.group(3))).isoformat()
        except ValueError:
            pass
    # YYYYMMDD in filename
    m = re.search(r"(20\d{2})(\d{2})(\d{2})", url)
    if m:
        try:
            return datetime.date(int(m.group(1)), int(m.group(2)), int(m.group(3))).isoformat()
        except ValueError:
            pass
    # DD-MM-YYYY or DD_MM_YYYY in filename
    m = re.search(r"(\d{2})[\-_](\d{2})[\-_](20\d{2})", url)
    if m:
        try:
            return datetime.date(int(m.group(3)), int(m.group(2)), int(m.group(1))).isoformat()
        except ValueError:
            pass
    return ""

def best_date(cell_text: str, url: str, context_text: str = "") -> str:
    d = parse_date(cell_text)
    if d:
        return d
    d = date_from_url(url)
    if d:
        return d
    for pat in [
        r"\b\d{1,2}[/\-\.]\d{1,2}[/\-\.]20\d{2}\b",
        r"\b[A-Za-z]{3,9}\s+\d{1,2},?\s+20\d{2}\b",
        r"\b\d{1,2}[\s\-][A-Za-z]{3,9}[\s\-]20\d{2}\b",
    ]:
        m2 = re.search(pat, context_text, re.IGNORECASE)
        if m2:
            d = parse_date(m2.group(0))
            if d:
                return d
    return ""

def clean_title(raw: str) -> str:
    t = re.sub(r"\s+", " ", raw).strip()
    t = re.sub(r"^[\d]+[\.\)]\s*", "", t)
    return t[:350]

def md5(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()

def fetch_html(url: str, timeout: int = 25, referer: str = "") -> str | None:
    hdrs = dict(HEADERS)
    if referer:
        hdrs["Referer"] = referer
    try:
        req = urllib.request.Request(url, headers=hdrs)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
            enc = r.headers.get_content_charset() or "utf-8"
            return raw.decode(enc, errors="replace")
    except Exception as e:
        log.warning("fetch_html(%s): %s", url[:80], e)
        return None

def download_pdf(url: str, dest: str, timeout: int = 40) -> bytes | None:
    try:
        req = urllib.request.Request(url, headers={**HEADERS,
            "Accept": "application/pdf,*/*",
            "Referer": "https://irdai.gov.in/"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = r.read()
        with open(dest, "wb") as f:
            f.write(data)
        log.info("  ↓ %d KB → %s", len(data)//1024, os.path.basename(dest))
        return data
    except Exception as e:
        log.warning("  PDF fail (%s): %s", url[:60], e)
        return None

def extract_pdf_text(path: str) -> str:
    if not PDFMINER_OK or not os.path.exists(path):
        return ""
    try:
        buf = StringIO()
        with open(path, "rb") as f:
            extract_text_to_fp(f, buf, laparams=LAParams(), output_type="text", codec=None)
        return buf.getvalue()[:8000]
    except Exception as e:
        log.warning("PDF extract %s: %s", path, e)
        return ""

def date_geq(pub_date: str, since: str) -> bool:
    """
    Returns True if pub_date >= since, handling partial dates.
    pub_date can be: YYYY-MM-DD, YYYY-MM, YYYY, or ''
    since is always YYYY-MM-DD
    """
    if not pub_date:
        return True  # unknown date → include it (don't skip)
    if len(pub_date) == 4:           # YYYY → treat as YYYY-01-01
        pd = pub_date + "-01-01"
    elif len(pub_date) == 7:         # YYYY-MM → treat as YYYY-MM-01
        pd = pub_date + "-01"
    else:
        pd = pub_date
    return pd >= since


def get_conn():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# IRDAI SCRAPER  — confirmed structure from live site
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#
# CONFIRMED TABLE STRUCTURE:
#   <table class="table table-bordered table-hover table-striped">
#   Columns: [Archive] [Short Description] [Last Updated=DATE] [Sub Title] [Reference No] [Documents=PDF link]
#
# Col index (0-based):
#   0 = Archive/Non-Archive (skip)
#   1 = Short Description   → USE as title (Hindi + English)
#   2 = Last Updated        → DATE in DD-MM-YYYY format ← EXACT date column
#   3 = Sub Title           → also useful for title fallback
#   4 = Reference No        → e.g. "IRDAI/REIN/ORD/RIN/18/1/2026"
#   5 = Documents           → contains <a href="/documents/...pdf">
#
# Pagination: ?_..._delta=60&_..._cur=2  (cur increments, delta=60)
# The portlet instance ID changes per page — use generic delta/start fallback too

def _extract_english_title(text: str) -> str:
    """
    IRDAI cells contain Hindi + English mixed text.
    Hindi uses Unicode range U+0900-U+097F (Devanagari).
    Strategy: split on whitespace tokens, keep only ASCII/Latin tokens,
    rejoin. If result is too short, fall back to full text.
    """
    tokens = text.split()
    # Keep tokens that are mostly ASCII (English, numbers, punctuation)
    english_tokens = []
    for tok in tokens:
        devanagari = sum(1 for c in tok if '\u0900' <= c <= '\u097F')
        if devanagari == 0 and len(tok) > 0:
            english_tokens.append(tok)
    result = " ".join(english_tokens).strip()
    # If we got something meaningful (>15 chars), use it; else use full text
    return result if len(result) > 15 else text.strip()


IRDAI_PORTLET   = "com_irdai_document_media_IRDAIDocumentMediaPortlet"
IRDAI_PREFIX    = f"_{IRDAI_PORTLET}_"
IRDAI_DELTA     = 60   # max shown in pagination controls is 60


def _irdai_page_url(base_url: str, page: int, delta: int = IRDAI_DELTA) -> str:
    """Build the correct IRDAI Liferay portlet pagination URL."""
    sep = "&" if "?" in base_url else "?"
    return (
        f"{base_url}{sep}"
        f"p_p_id={IRDAI_PORTLET}&p_p_lifecycle=0&p_p_state=normal&p_p_mode=view&"
        f"{IRDAI_PREFIX}delta={delta}&"
        f"{IRDAI_PREFIX}resetCur=false&"
        f"{IRDAI_PREFIX}cur={page}"
    )


def _irdai_total_pages(soup) -> int:
    """Extract total page count from 'Page 1 of N' text in pagination controls."""
    for el in soup.find_all(class_=re.compile(r"lfr-pagination-page-selector|taglib-page-iterator")):
        m = re.search(r"Page\s+\d+\s+of\s+(\d+)", el.get_text())
        if m:
            return int(m.group(1))
    # Fallback: count page number links
    page_nums = []
    for a in soup.find_all("a", href=True):
        if IRDAI_PREFIX + "cur=" in a.get("href", ""):
            t = a.get_text(strip=True)
            if t.isdigit():
                page_nums.append(int(t))
    return max(page_nums) if page_nums else 1


def scrape_irdai(job: dict, since: str = SINCE_DATE) -> list[dict]:
    """
    Scrape IRDAI using confirmed Liferay portlet pagination URL.
    OPTIMISED: stops as soon as a full page of docs is all older than `since`.
    Full resync (since=2020) still reads all pages normally.
    """
    base_url    = job["url"]
    all_docs: list[dict] = []
    seen_urls: set[str]  = set()
    total_pages = 1

    # For Sync Now (since = ~60 days ago), we can stop early.
    # For Full Resync (since = 2020-01-01), we read everything.
    is_quick_sync = since > "2024-01-01"

    for page in range(1, 500):
        url = base_url if page == 1 else _irdai_page_url(base_url, page)

        log.info("  [IRDAI] %s page=%d/%d",job["section"], page, total_pages)

        html = fetch_html(url, referer="https://irdai.gov.in/")
        if not html:
            log.warning("  [IRDAI] No HTML, stopping")
            break

        soup = BeautifulSoup(html, "html.parser")

        if page == 1:
            total_pages = _irdai_total_pages(soup)
            log.info("  [IRDAI] %s — total pages: %d", job["section"], total_pages)

        found_on_page = 0
        old_on_page   = 0

        tables = soup.find_all("table", class_=lambda c: c and "table" in c.split())
        if not tables:
            tables = soup.find_all("table")

        for table in tables:
            for row in table.find_all("tr"):
                cells = row.find_all("td")
                if len(cells) < 2:
                    continue

                pub_date = ""
                date_cell_text = ""
                if len(cells) >= 6:
                    date_cell_text = cells[2].get_text(" ", strip=True)
                    pub_date = parse_date(date_cell_text)
                if not pub_date:
                    for cell in cells:
                        ct = cell.get_text(" ", strip=True)
                        pd = parse_date(ct)
                        if pd and pd.startswith("20"):
                            pub_date = pd
                            date_cell_text = ct
                            break

                if pub_date and not date_geq(pub_date, since):
                    old_on_page += 1
                    continue

                pdf_href = ""
                doc_url  = ""
                for cell in reversed(cells):
                    for a in cell.find_all("a", href=True):
                        h = a["href"].strip()
                        if not h or h.startswith("javascript") or h == "#":
                            continue
                        if h.lower().endswith(".pdf") or "/documents/" in h.lower():
                            pdf_href = h
                            break
                        if ("/web/" in h or "/home/" in h) and not doc_url:
                            doc_url = h
                    if pdf_href:
                        break

                if pdf_href:
                    href = pdf_href if pdf_href.startswith("http") else "https://irdai.gov.in" + pdf_href
                elif doc_url:
                    href = doc_url if doc_url.startswith("http") else "https://irdai.gov.in" + doc_url
                else:
                    href = base_url

                title  = ""
                ref_no = ""
                if len(cells) >= 6:
                    desc   = _extract_english_title(cells[1].get_text(" ", strip=True))
                    sub    = _extract_english_title(cells[3].get_text(" ", strip=True))
                    ref_no = cells[4].get_text(" ", strip=True).strip()
                    title  = sub if (len(sub) > len(desc) and len(sub) > 10) else desc
                elif len(cells) >= 3:
                    for cell in cells:
                        ct = _extract_english_title(cell.get_text(" ", strip=True))
                        if ct and ct != date_cell_text and len(ct) > 10:
                            title = ct
                            break

                if not title:
                    for cell in cells:
                        for a in cell.find_all("a", href=True):
                            at = a.get_text(" ", strip=True)
                            if len(at) > 8:
                                title = at
                                break
                        if title:
                            break
                if not title and href != base_url:
                    fname = os.path.basename(urllib.parse.urlparse(href).path)
                    title = fname.replace("_", " ").replace("-", " ").replace(".pdf", "")
                if not title:
                    continue

                if ref_no and len(ref_no) > 3 and ref_no not in title:
                    title = f"{ref_no} — {title}"
                title = clean_title(title)

                if not pub_date:
                    pub_date = best_date("", href, row.get_text(" ", strip=True))

                dedup_key = href if href != base_url else title[:80]
                if dedup_key in seen_urls:
                    continue
                seen_urls.add(dedup_key)

                all_docs.append({
                    "title":    title,
                    "url":      href,
                    "pub_date": pub_date or "",
                    "source":   job["source"],
                    "section":  job["section"],
                    "ref_no":   ref_no,
                })
                found_on_page += 1

        log.info("  [IRDAI] %s page=%d → %d new, %d old",
                 job["section"], page, found_on_page, old_on_page)

        # ── Early exit for Sync Now ──────────────────────────────────
        # If every doc on this page is older than since, no point reading further.
        # IRDAI is date-sorted newest-first so everything after is also old.
        total_on_page = found_on_page + old_on_page
        if is_quick_sync and total_on_page > 0 and found_on_page == 0:
            log.info("  [IRDAI] %s — full page is pre-%s, stopping early (page %d/%d)",
                     job["section"], since, page, total_pages)
            break

        if page >= total_pages:
            log.info("  [IRDAI] %s — all %d pages done", job["section"], total_pages)
            break

        time.sleep(1.2)

    log.info("  [IRDAI] %s TOTAL: %d docs", job["section"], len(all_docs))
    return all_docs




# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# SEBI SCRAPER — confirmed structure
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#
# CONFIRMED TABLE STRUCTURE:
#   <td>Jun 25, 2025</td>
#   <td><a href="/legal/regulations/jun-2025/filename.pdf">Title</a></td>
#
# Date format: "Mon DD, YYYY" e.g. "Jun 25, 2025"
# PDF: relative href starting with /legal/
# Pagination: &action=0&currIndex=N (N=0,25,50...)

def scrape_sebi(job: dict, since: str = SINCE_DATE) -> list[dict]:
    base_url = job["url"]
    all_docs: list[dict] = []
    seen: set[str] = set()
    page_size = 25
    idx = 0
    consecutive_empty = 0
    all_old_pages = 0

    # Quick sync stops after 1 all-old page; full resync waits for 2
    is_quick_sync = since > "2024-01-01"
    max_old_pages = 1 if is_quick_sync else 2

    while True:
        url = base_url if idx == 0 else f"{base_url}&action=0&currIndex={idx}"
        log.info("  [SEBI] %s idx=%d", job["section"], idx)
        html = fetch_html(url, referer="https://www.sebi.gov.in/")
        if not html:
            break

        soup = BeautifulSoup(html, "html.parser")
        found    = 0
        old_docs = 0

        for row in soup.find_all("tr"):
            cells = row.find_all("td")
            if len(cells) < 2:
                continue

            # Date in first cell: "Jun 25, 2025"
            date_text = cells[0].get_text(" ", strip=True)
            pub_date  = parse_date(date_text)
            if not pub_date:
                pub_date = parse_date(cells[1].get_text(" ", strip=True))
                if not pub_date:
                    continue

            if not date_geq(pub_date, since):
                old_docs += 1
                continue  # skip but keep scanning

            # Find link
            pdf_a = None
            for cell in cells[1:]:
                for a in cell.find_all("a", href=True):
                    h = a["href"]
                    if h and not h.startswith("#") and "HomeAction" not in h:
                        pdf_a = a
                        break
                if pdf_a:
                    break

            if not pdf_a:
                continue

            href = pdf_a["href"]
            if not href.startswith("http"):
                href = "https://www.sebi.gov.in" + href
            if href in seen:
                continue
            seen.add(href)

            title = pdf_a.get_text(" ", strip=True)
            if len(title) < 8:
                for cell in cells[1:]:
                    ct = cell.get_text(" ", strip=True)
                    if len(ct) > len(title):
                        title = ct
            if not title:
                title = os.path.basename(urllib.parse.urlparse(href).path)

            title = clean_title(title)
            all_docs.append({
                "title":   title,
                "url":     href,
                "pub_date": pub_date,
                "source":  "SEBI",
                "section": job["section"],
            })
            found += 1

        log.info("  [SEBI] %s idx=%d → %d new, %d old", job["section"], idx, found, old_docs)

        total_rows_this_page = found + old_docs
        if total_rows_this_page == 0:
            # Genuinely empty page — no rows at all
            consecutive_empty += 1
            if consecutive_empty >= 2:
                log.info("  [SEBI] %s — 2 empty pages, done", job["section"])
                break
        else:
            consecutive_empty = 0
            # If all rows are pre-since AND SEBI is date-sorted newest-first,
            # we've gone past our window — stop
            if old_docs > 0 and found == 0:
                all_old_pages += 1
                if all_old_pages >= max_old_pages:
                    log.info("  [SEBI] %s — past since date, stopping", job["section"])
                    break
            else:
                all_old_pages = 0

        # Hard cap at 600 pages = 15,000 docs max per section
        if idx >= 600 * page_size:
            log.info("  [SEBI] Hit page cap, stopping")
            break

        idx += page_size
        time.sleep(0.8)

    log.info("  [SEBI] %s TOTAL: %d docs", job["section"], len(all_docs))
    return all_docs


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# DFS SCRAPER
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def scrape_dfs(job: dict, since: str = SINCE_DATE) -> list[dict]:
    url = job["url"]

    # Direct PDF URL
    if url.lower().endswith(".pdf"):
        filename = os.path.basename(urllib.parse.urlparse(url).path)
        title = re.sub(r"[\-_]", " ", filename.replace(".pdf", "")).strip()
        pub_date = date_from_url(url)
        return [{"title": title, "url": url, "pub_date": pub_date,
                 "source": "DFS", "section": job["section"]}]

    docs = []
    seen_urls: set[str] = set()
    seen_titles: set[str] = set()

    def scrape_page(page_url: str, depth: int = 0):
        """Fetch a page and collect all PDF links. Follow sub-page links up to depth 2."""
        html = fetch_html(page_url, referer="https://financialservices.gov.in/")
        if not html:
            return
        soup = BeautifulSoup(html, "html.parser")
        base_domain = "https://financialservices.gov.in"

        for a in soup.find_all("a", href=True):
            h = a["href"].strip()
            if not h or h.startswith("javascript") or h == "#":
                continue

            # Resolve relative URLs
            if not h.startswith("http"):
                h = urllib.parse.urljoin(page_url, h)

            # Skip external domains
            if "financialservices.gov.in" not in h:
                continue

            # Collect PDF/DOC files
            if any(ext in h.lower() for ext in [".pdf", ".doc", ".docx"]):
                if h in seen_urls:
                    continue
                seen_urls.add(h)

                title = a.get_text(" ", strip=True).strip()
                if len(title) < 5:
                    par = a.find_parent(["td", "li", "div", "p", "h3", "h4"])
                    title = par.get_text(" ", strip=True)[:300] if par else ""
                if not title:
                    title = os.path.basename(urllib.parse.urlparse(h).path)
                    title = re.sub(r"[\-_]", " ", title.replace(".pdf","").replace(".docx","").replace(".doc","")).strip()

                title = clean_title(title)
                title_key = title.lower()[:80]
                if title_key in seen_titles:
                    continue
                seen_titles.add(title_key)

                ctx = a.find_parent(["tr","li","div","section"])
                pub_date = best_date("", h, ctx.get_text(" ", strip=True)[:200] if ctx else "")

                docs.append({"title": title, "url": h, "pub_date": pub_date,
                             "source": "DFS", "section": job["section"]})

            # Follow sub-page links within DFS (depth limit to avoid crawling entire site)
            elif depth < 2 and "/beta/en/" in h and h not in seen_urls:
                # Only follow links that look like document listing pages
                link_text = a.get_text(" ", strip=True).lower()
                h_lower = h.lower()
                is_listing = any(kw in h_lower or kw in link_text for kw in [
                    "insurance", "act", "rule", "regulation", "circular",
                    "notification", "amendment", "ordinance", "gazette"
                ])
                if is_listing and h not in seen_urls:
                    seen_urls.add(h)
                    time.sleep(0.5)
                    scrape_page(h, depth + 1)

    scrape_page(url)
    log.info("  DFS [%s] → %d docs", job["section"], len(docs))
    return docs


SCRAPER_FN = {
    "IRDAI": scrape_irdai,
    "SEBI":  scrape_sebi,
    "DFS":   scrape_dfs,
}


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# INGESTION
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def run_scrape(job_ids=None, download_pdfs=False, since=None):
    conn = get_conn()
    c    = conn.cursor()
    now  = datetime.datetime.now(datetime.timezone.utc).isoformat()

    # If no since given, use 30 days ago for regular syncs (fast),
    # but SINCE_DATE for full resyncs triggered from CLI with --since
    if since is None:
        since = SINCE_DATE  # default full history

    if job_ids:
        ph   = ",".join("?" * len(job_ids))
        jobs = c.execute(f"SELECT * FROM scrape_jobs WHERE id IN ({ph})", job_ids).fetchall()
    else:
        jobs = c.execute("SELECT * FROM scrape_jobs ORDER BY source DESC, id").fetchall()

    # Pre-load all existing URLs AND title hashes for fast dedup
    existing_urls   = set(r[0] for r in c.execute("SELECT url FROM documents WHERE url IS NOT NULL").fetchall())
    existing_titles = set(r[0].lower().strip()[:120] for r in c.execute("SELECT title FROM documents").fetchall())
    log.info("Existing docs in DB: %d", len(existing_urls))

    total_new = 0
    for job in [dict(j) for j in jobs]:
        log.info("━━━ %s / %s", job["source"], job["section"])
        fn = SCRAPER_FN.get(job["source"], scrape_irdai)

        try:
            raw_docs = fn(job, since=since)
        except Exception as e:
            log.error("Scraper error %s/%s: %s", job["source"], job["section"], e)
            c.execute("UPDATE scrape_jobs SET status='error',error_msg=?,last_run=? WHERE id=?",
                      (str(e)[:500], now, job["id"]))
            conn.commit()
            continue

        if not raw_docs:
            c.execute("UPDATE scrape_jobs SET status='ok',last_run=?,docs_found=0 WHERE id=?",
                      (now, job["id"]))
            conn.commit()
            continue

        new_count = 0
        for d in raw_docs:
            # Date filter — use date_geq to handle partial dates (YYYY, YYYY-MM)
            if d.get("pub_date") and not date_geq(d["pub_date"], since):
                continue

            # ── Dedup ────────────────────────────────────────────────
            doc_url   = (d.get("url") or "").strip()
            title_key = d["title"].lower().strip()[:120]
            is_section_page = doc_url == job["url"]

            if doc_url and not is_section_page and doc_url in existing_urls:
                continue  # URL already in DB
            if is_section_page and title_key in existing_titles:
                continue  # title already in DB (section-page fallback only)

            category = classify_category(d["title"])
            pdf_path = pdf_text = content_hash = None

            if download_pdfs and doc_url and not is_section_page:
                if any(doc_url.lower().endswith(x) for x in [".pdf", ".doc", ".docx"]):
                    safe = re.sub(r"[^\w\-]", "_", d["title"][:40])
                    dest = os.path.join(PDF_DIR, f"{job['source']}_{safe}_{int(time.time())}.pdf")
                    pdf_bytes = download_pdf(doc_url, dest)
                    if pdf_bytes:
                        pdf_path     = dest
                        content_hash = md5(pdf_bytes)
                        pdf_text     = extract_pdf_text(dest)
                    time.sleep(0.8)

            impact, reason = classify_impact(d["title"], pdf_text or "")

            # Use NULL url for section-page fallbacks so dedup stays clean
            insert_url = None if is_section_page else (doc_url or None)

            try:
                c.execute("""
                    INSERT INTO documents
                      (title,source,category,doc_type,url,pdf_path,pub_date,
                       fetched_at,content_hash,impact_level,impact_reason,is_read)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,0)
                """, (d["title"], job["source"], category, category,
                      insert_url, pdf_path, d.get("pub_date"),
                      now, content_hash, impact, reason))
            except sqlite3.IntegrityError:
                continue  # race condition duplicate

            if impact == "High":
                c.execute("""INSERT INTO alerts (doc_id,title,body,level,created_at)
                             VALUES (?,?,?,?,?)""",
                          (c.lastrowid,
                           f"High-impact: {d['title'][:80]}",
                           f"{job['source']} · {category} · {reason}",
                           "critical", now))

            # Add to in-memory sets so later jobs in same run don't re-insert
            if insert_url:
                existing_urls.add(insert_url)
            existing_titles.add(title_key)

            new_count += 1
            total_new += 1

        page_hash = md5("|".join((d.get("url") or d["title"]) for d in raw_docs).encode())
        c.execute("""UPDATE scrape_jobs SET status='ok',last_run=?,last_hash=?,
                     docs_found=?,error_msg=NULL WHERE id=?""",
                  (now, page_hash, new_count, job["id"]))
        conn.commit()
        log.info("  ✓ %d new docs saved for %s/%s", new_count, job["source"], job["section"])

    conn.close()
    log.info("━━━ Scrape complete. Total new: %d", total_new)
    return total_new


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# BOOTSTRAP
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
ALL_SOURCES = [
    # ── IRDAI (11 sections) ───────────────────────────────
    ("IRDAI","Circulars",               "https://irdai.gov.in/circulars"),
    ("IRDAI","Notifications",           "https://irdai.gov.in/notifications"),
    ("IRDAI","Guidelines",              "https://irdai.gov.in/guidelines"),
    ("IRDAI","Orders",                  "https://irdai.gov.in/orders1"),
    ("IRDAI","Notices",                 "https://irdai.gov.in/notices1"),
    ("IRDAI","Consolidated Regulations","https://irdai.gov.in/consolidated-gazette-notified-regulations"),
    ("IRDAI","Updated Regulations",     "https://irdai.gov.in/updated-regulations"),
    ("IRDAI","Rules",                   "https://irdai.gov.in/rules"),
    ("IRDAI","Acts",                    "https://irdai.gov.in/acts"),
    ("IRDAI","AML/CFT",                 "https://irdai.gov.in/antimoney-laundering"),
    ("IRDAI","Exposure Drafts",         "https://irdai.gov.in/exposure-drafts"),
    # ── SEBI (8 sections) ────────────────────────────────
    # ssid confirmed from SEBI website navigation:
    # ssid=7  → Circulars (highest volume — 300+ since 2020)
    # ssid=6  → Master Circulars
    # ssid=82 → Regulations
    # ssid=1  → Rules (Legal)
    # ssid=2  → Gazette Notifications (Legal)
    # ssid=3  → Acts (Legal)
    # ssid=5  → Guidelines
    # ssid=96 → Advisory/Guidance
    ("SEBI","Circulars",               "https://www.sebi.gov.in/sebiweb/home/HomeAction.do?doListing=yes&sid=1&ssid=7&smid=0"),
    ("SEBI","Master Circulars",        "https://www.sebi.gov.in/sebiweb/home/HomeAction.do?doListing=yes&sid=1&ssid=6&smid=0"),
    ("SEBI","Regulations",             "https://www.sebi.gov.in/sebiweb/home/HomeAction.do?doListing=yes&sid=1&ssid=82&smid=0"),
    ("SEBI","Rules",                   "https://www.sebi.gov.in/sebiweb/home/HomeAction.do?doListingLegal=yes&sid=1&ssid=1&smid=0"),
    ("SEBI","Gazette Notifications",   "https://www.sebi.gov.in/sebiweb/home/HomeAction.do?doListingLegal=yes&sid=1&ssid=2&smid=0"),
    ("SEBI","Acts",                    "https://www.sebi.gov.in/sebiweb/home/HomeAction.do?doListingLegal=yes&sid=1&ssid=3&smid=0"),
    ("SEBI","Guidelines",              "https://www.sebi.gov.in/sebiweb/home/HomeAction.do?doListing=yes&sid=1&ssid=5&smid=0"),
    ("SEBI","Advisory/Guidance",       "https://www.sebi.gov.in/sebiweb/home/HomeAction.do?doListing=yes&sid=1&ssid=96&smid=0"),
    # ── DFS (multiple sections) ───────────────────────────
    ("DFS", "Acts & Rules",            "https://financialservices.gov.in/beta/en/insurance-act-associated-rules"),
    ("DFS", "Insurance Act 1938",      "https://financialservices.gov.in/beta/en/actsandrules/insurance-act-1938"),
    ("DFS", "Insurance Overview",      "https://financialservices.gov.in/beta/en/page/insurance-overview"),
    ("DFS", "Insurance GST FAQ",       "https://financialservices.gov.in/beta/sites/default/files/2026-02/Insurance-gst-faq.pdf"),
]

def _bootstrap_db():
    conn = get_conn()
    c = conn.cursor()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS documents (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        title         TEXT NOT NULL,
        source        TEXT NOT NULL,
        category      TEXT NOT NULL,
        doc_type      TEXT,
        url           TEXT UNIQUE,
        pdf_path      TEXT,
        pub_date      TEXT,
        fetched_at    TEXT,
        content_hash  TEXT,
        ai_summary    TEXT,
        impact_level  TEXT DEFAULT 'Low',
        impact_reason TEXT,
        is_read       INTEGER DEFAULT 0,
        tags          TEXT DEFAULT '[]'
    );
    CREATE TABLE IF NOT EXISTS scrape_jobs (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        source     TEXT NOT NULL,
        url        TEXT NOT NULL,
        section    TEXT,
        last_run   TEXT,
        last_hash  TEXT,
        docs_found INTEGER DEFAULT 0,
        status     TEXT DEFAULT 'pending',
        error_msg  TEXT
    );
    CREATE TABLE IF NOT EXISTS alerts (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        doc_id     INTEGER REFERENCES documents(id),
        title      TEXT NOT NULL,
        body       TEXT,
        level      TEXT DEFAULT 'info',
        created_at TEXT,
        is_read    INTEGER DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS chat_history (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        doc_id     INTEGER REFERENCES documents(id),
        role       TEXT NOT NULL,
        content    TEXT NOT NULL,
        created_at TEXT
    );
    CREATE TABLE IF NOT EXISTS compliance_deadlines (
        id        INTEGER PRIMARY KEY AUTOINCREMENT,
        doc_id    INTEGER REFERENCES documents(id),
        title     TEXT NOT NULL,
        deadline  TEXT NOT NULL,
        days_left INTEGER,
        team      TEXT,
        status    TEXT DEFAULT 'pending'
    );
    """)
    # Insert any sources not already in the DB (handles new sources added to ALL_SOURCES)
    existing_urls = {r[0] for r in c.execute("SELECT url FROM scrape_jobs").fetchall()}
    added = 0
    for src, section, url in ALL_SOURCES:
        if url not in existing_urls:
            c.execute("INSERT INTO scrape_jobs (source,section,url) VALUES (?,?,?)",
                      (src, section, url))
            added += 1
    if added:
        log.info("Added %d new scrape sources to DB", added)
    conn.commit()
    conn.close()
    log.info("DB ready: %s", DB_PATH)


if __name__ == "__main__":
    import sys
    _bootstrap_db()
    download = "--download" in sys.argv
    yr = next((a for a in sys.argv if a.startswith("--since=")), None)
    since = yr.split("=")[1] + "-01-01" if yr else SINCE_DATE
    log.info("Scraping since %s | download_pdfs=%s", since, download)
    run_scrape(download_pdfs=download, since=since)
