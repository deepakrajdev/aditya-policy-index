"""
PolicyWatch — Backend Server
Windows-compatible. All files live in the SAME folder:

    PolicyWatch/
        server.py        <- this file (run this)
        scraper.py       <- web scraper
        index.html       <- frontend
        policywatch.db   <- SQLite (auto-created on first run)
        pdfs/            <- downloaded PDFs

Run:
    python server.py
    Open: http://localhost:8000
"""

import os, sys, re, json, time, sqlite3, logging, datetime, threading, secrets, hashlib
import urllib.request, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from io import StringIO

# ── Config ──────────────────────────────────────────────────────────
BASE_DIR     = os.path.dirname(os.path.abspath(__file__))
DB_PATH      = os.path.join(BASE_DIR, "policywatch.db")
PDF_DIR      = os.path.join(BASE_DIR, "pdfs")
INDEX_HTML   = os.path.join(BASE_DIR, "index.html")
PORT         = 8000
OLLAMA_URL   = "http://localhost:11434/api/chat"
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "gpt-oss:120b-cloud")

# ── Auth config ──────────────────────────────────────────────────────
SESSION_TTL  = 8 * 3600   # 8 hours
_sessions: dict = {}      # token → {username, role, expiry}
ADMIN_ROLE   = "admin"
USER_ROLE    = "user"
DEPT_ROLE    = "dept"

os.makedirs(PDF_DIR, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] %(levelname)s %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
log = logging.getLogger("PolicyWatch")

# ── Database init (inline — no subfolder needed) ────────────────────
def get_conn():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def init_db():
    conn = get_conn()
    c    = conn.cursor()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS documents (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        title         TEXT NOT NULL,
        source        TEXT NOT NULL,
        category      TEXT NOT NULL,
        doc_type      TEXT,
        url           TEXT,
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
        id       INTEGER PRIMARY KEY AUTOINCREMENT,
        doc_id   INTEGER REFERENCES documents(id),
        title    TEXT NOT NULL,
        deadline TEXT NOT NULL,
        days_left INTEGER,
        team     TEXT,
        status   TEXT DEFAULT 'pending'
    );
    CREATE TABLE IF NOT EXISTS users (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        username     TEXT NOT NULL UNIQUE COLLATE NOCASE,
        password_sha TEXT NOT NULL,
        role         TEXT NOT NULL DEFAULT 'user',
        dept_name    TEXT,
        access_depts TEXT DEFAULT '[]',
        created_at   TEXT,
        last_login   TEXT
    );
    CREATE TABLE IF NOT EXISTS doc_reviews (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        doc_id       INTEGER NOT NULL REFERENCES documents(id),
        dept_name    TEXT NOT NULL,
        status       TEXT NOT NULL DEFAULT 'pending',
        reviewer     TEXT,
        remarks      TEXT,
        reviewed_at  TEXT,
        created_at   TEXT NOT NULL,
        UNIQUE(doc_id, dept_name)
    );
    CREATE TABLE IF NOT EXISTS user_doc_reads (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id    INTEGER NOT NULL REFERENCES users(id),
        doc_id     INTEGER NOT NULL REFERENCES documents(id),
        opened_at  TEXT NOT NULL,
        UNIQUE(user_id, doc_id)
    );
    """)

    # Add dept_name to users if not present
    user_cols = {r[1] for r in c.execute("PRAGMA table_info(users)").fetchall()}
    if 'dept_name' not in user_cols:
        c.execute("ALTER TABLE users ADD COLUMN dept_name TEXT")
        log.info("DB: added users.dept_name")
    if 'access_depts' not in user_cols:
        c.execute("ALTER TABLE users ADD COLUMN access_depts TEXT DEFAULT '[]'")
        log.info("DB: added users.access_depts")
        seeded = c.execute(
            "SELECT id, dept_name FROM users WHERE dept_name IS NOT NULL AND TRIM(dept_name) != ''"
        ).fetchall()
        for row in seeded:
            c.execute(
                "UPDATE users SET access_depts=? WHERE id=?",
                (json.dumps([row["dept_name"]]), row["id"])
            )

    # Add analysis columns if not present (safe to run multiple times)
    existing_cols = {r[1] for r in c.execute("PRAGMA table_info(documents)").fetchall()}
    for col, dtype in [
        ("ai_impact_level",  "TEXT"),
        ("ai_impact_reason", "TEXT"),
        ("dept_tags",        "TEXT DEFAULT '[]'"),
        ("dept_impact",      "TEXT DEFAULT '{}'"),
        ("analysed_at",      "TEXT"),
        ("analysis_version", "INTEGER DEFAULT 0"),
    ]:
        if col not in existing_cols:
            c.execute(f"ALTER TABLE documents ADD COLUMN {col} {dtype}")
            log.info("DB: added column %s", col)

    # Seed default Admin user if no users exist
    if c.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        c.execute(
            "INSERT INTO users (username, password_sha, role, created_at) VALUES (?,?,?,?)",
            ("Admin",
             hashlib.sha256(b"Hsbc@123").hexdigest(),
             ADMIN_ROLE,
             datetime.datetime.now(datetime.timezone.utc).isoformat())
        )
        log.info("Default admin user created: Admin / Hsbc@123")

    if c.execute("SELECT COUNT(*) FROM scrape_jobs").fetchone()[0] == 0:
        for _src, _sec, _url in [
            ("IRDAI","Notifications",            "https://irdai.gov.in/notifications"),
            ("IRDAI","Consolidated Regulations", "https://irdai.gov.in/consolidated-gazette-notified-regulations"),
            ("IRDAI","Updated Regulations",      "https://irdai.gov.in/updated-regulations"),
            ("IRDAI","Rules",                    "https://irdai.gov.in/rules"),
            ("IRDAI","Orders",                   "https://irdai.gov.in/orders1"),
            ("IRDAI","Notices",                  "https://irdai.gov.in/notices1"),
            ("IRDAI","Acts",                     "https://irdai.gov.in/acts"),
            ("IRDAI","AML/CFT",                  "https://irdai.gov.in/antimoney-laundering"),
            ("SEBI","Regulations",               "https://www.sebi.gov.in/sebiweb/home/HomeAction.do?doListing=yes&sid=1&ssid=82&smid=0"),
            ("SEBI","Rules",                     "https://www.sebi.gov.in/sebiweb/home/HomeAction.do?doListingLegal=yes&sid=1&ssid=1&smid=0"),
            ("SEBI","Gazette Notifications",     "https://www.sebi.gov.in/sebiweb/home/HomeAction.do?doListingLegal=yes&sid=1&ssid=2&smid=0"),
            ("SEBI","Acts",                      "https://www.sebi.gov.in/sebiweb/home/HomeAction.do?doListingLegal=yes&sid=1&ssid=3&smid=0"),
            ("SEBI","Guidelines",                "https://www.sebi.gov.in/sebiweb/home/HomeAction.do?doListing=yes&sid=1&ssid=5&smid=0"),
            ("SEBI","Acts (Legal)",              "https://www.sebi.gov.in/sebiweb/home/HomeAction.do?doListing=yes&sid=1&ssid=6&smid=0"),
            ("SEBI","Advisory/Guidance",         "https://www.sebi.gov.in/sebiweb/home/HomeAction.do?doListing=yes&sid=1&ssid=96&smid=0"),
            ("SEBI","Master Circulars",          "https://www.sebi.gov.in/sebiweb/home/HomeAction.do?doListing=yes&sid=1&ssid=7&smid=0"),
            ("DFS","Acts & Rules",               "https://financialservices.gov.in/beta/en/insurance-act-associated-rules"),
            ("DFS","Insurance GST FAQ",          "https://financialservices.gov.in/beta/sites/default/files/2026-02/Insurance-gst-faq.pdf"),
        ]:
            c.execute("INSERT INTO scrape_jobs (source,section,url) VALUES (?,?,?)", (_src, _sec, _url))

    if c.execute("SELECT COUNT(*) FROM documents").fetchone()[0] == 0:
        c.executescript("""
        INSERT INTO documents (title,source,category,doc_type,pub_date,impact_level,impact_reason,is_read,url) VALUES
          ('IRDAI/ACTL/MSTCIR/MISC/89/6/2024 — Master Circular on Life Insurance Products',
           'IRDAI','Master Circular','Master Circular','2024-06-13','High','Master Circular — sweeping compliance change',0,
           'https://irdai.gov.in/web/guest/circulars'),
          ('Master Circular on Rural, Social Sector & Motor Third Party Obligations 2025',
           'IRDAI','Master Circular','Master Circular','2025-07-25','High','Rural/social sector — statutory obligation',0,
           'https://irdai.gov.in/web/guest/circulars'),
          ('IRDAI (Insurance Products) Regulations, 2024 — Gazette Notified',
           'IRDAI','Regulation','Gazette Regulation','2024-03-19','High','Insurance Products Regulations',0,
           'https://irdai.gov.in/consolidated-gazette-notified-regulations'),
          ('IRDAI (Protection of Policyholders Interests) Regulations, 2024',
           'IRDAI','Regulation','Gazette Regulation','2024-03-19','High','Policyholder protection — mandatory compliance',1,
           'https://irdai.gov.in/consolidated-gazette-notified-regulations'),
          ('IRDAI (Expenses of Management incl. Commission) Regulations, 2024',
           'IRDAI','Regulation','Gazette Regulation','2024-01-22','High','EoM regulations — commission & cost caps',1,
           'https://irdai.gov.in/consolidated-gazette-notified-regulations'),
          ('Master Circular on Expenses of Management including Commission, 2024',
           'IRDAI','Master Circular','Master Circular','2024-05-15','High','Master Circular — EoM commission caps',1,
           'https://irdai.gov.in/web/guest/circulars'),
          ('Master Circular on Health Insurance Business, 2024',
           'IRDAI','Master Circular','Master Circular','2024-05-29','Medium','Health insurance operations',1,
           'https://irdai.gov.in/web/guest/circulars'),
          ('Master Circular on Submission of Returns, 2024',
           'IRDAI','Master Circular','Master Circular','2024-06-14','Medium','Statutory returns',1,
           'https://irdai.gov.in/web/guest/circulars'),
          ('IRDAI (Actuarial, Finance and Investment Functions) Regulations, 2024',
           'IRDAI','Regulation','Gazette Regulation','2024-03-19','Medium','Actuarial functions',1,
           'https://irdai.gov.in/consolidated-gazette-notified-regulations'),
          ('IRDAI AML/CFT Master Direction — Updated 2024',
           'IRDAI','AML/CFT','Master Direction','2024-08-01','High','AML/CFT — mandatory compliance',1,
           'https://irdai.gov.in/anti-money-laundering-and-cft'),
          ('SEBI (Research Analysts) (Second Amendment) Regulations, 2025',
           'SEBI','Regulation','Gazette Notification','2025-01-01','Low','General regulatory information',1,
           'https://www.sebi.gov.in/sebiweb/home/HomeAction.do'),
          ('SEBI (Investment Advisers) (Second Amendment) Regulations, 2025',
           'SEBI','Regulation','Gazette Notification','2025-01-01','Low','General regulatory information',1,
           'https://www.sebi.gov.in/sebiweb/home/HomeAction.do'),
          ('SEBI Master Circular — ICDR 2025',
           'SEBI','Master Circular','Master Circular','2026-02-01','Medium','Master Circular — ICDR compliance',0,
           'https://www.sebi.gov.in/sebiweb/home/HomeAction.do');
        """)

    if c.execute("SELECT COUNT(*) FROM compliance_deadlines").fetchone()[0] == 0:
        c.executescript("""
        INSERT INTO compliance_deadlines (doc_id,title,deadline,team) VALUES
          (2,'Q3 Rural Obligation Return to IRDAI','2026-03-31','Compliance, Operations'),
          (10,'AML Annual Review Submission','2026-04-30','Compliance, Legal'),
          (5,'EoM Annual Return — Audit Committee Sign-off','2026-05-31','Finance, Actuarial'),
          (12,'SEBI KYC Update — Implementation Deadline','2026-06-30','Distribution, IT'),
          (1,'IRDAI Annual Compliance Certificate','2026-09-30','Compliance');
        """)

    if c.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 0:
        c.executescript("""
        INSERT INTO alerts (doc_id,title,body,level,created_at,is_read) VALUES
          (1,'Surrender Value Rules — Effective Now',
           'SSV now payable after 1st policy year. All traditional plans must comply.',
           'critical','2024-10-01',0),
          (2,'Rural Obligation Targets FY26',
           'Must cover 25,000 Gram Panchayats. Quarterly reporting within 30 days of quarter end.',
           'warning','2025-07-25',0),
          (5,'EoM Board Policy Review Due',
           'Annual Board-approved EoM & Commission Policy review required before FY end.',
           'warning','2026-03-01',0),
          (13,'New Docs Detected — SEBI Portal',
           'Scraper detected 2 new documents. AI classification in progress.',
           'info','2026-03-09',0);
        """)

    conn.commit()
    conn.close()
    log.info("Database ready: %s", DB_PATH)


# ── Ollama ──────────────────────────────────────────────────────────
SYSTEM_PROMPT_DOC = """You are a regulatory compliance assistant for an insurance organization.

When answering about a pinned document, use this format:
**Document Overview**
- Reference: [title + date]
- Issuing Authority: [source]
- Date: [formatted date]
- Document Type: [category]
- Impact: [impact level + brief reason]

What the [notification/circular/regulation] does: [2-3 sentences from the document text]

How it may affect the organization: [specific implications, or state "not directly applicable" if so]

[If PDF unavailable: say so briefly, provide the URL, and note whether it's HTML or PDF]

For general questions (latest docs, date ranges): use the database context provided and list results clearly.
Never invent details. Use exact titles."""

SYSTEM_PROMPT_GENERAL = """You are a regulatory compliance assistant for an insurance organization.

For date/period questions (e.g. "notifications in March 2025"):
- List ALL documents found in the database for that period
- Format: numbered list with title, date, source, impact
- If none found, say exactly that — don't say "only recent entries exist"

For document detail questions: give structured overview (reference, authority, date, what it does, impact)

For general questions: be helpful and direct. Cite exact titles and dates from the database.

The database context is provided above the user question — use it as the source of truth."""

def call_ollama(messages, model=OLLAMA_MODEL, system_prompt=None):
    if system_prompt is None:
        system_prompt = SYSTEM_PROMPT_GENERAL
    payload = json.dumps({
        "model":    model,
        "messages": [{"role": "system", "content": system_prompt}] + messages,
        "stream":   False,
        "options":  {"temperature": 0.4, "num_predict": 2048, "num_ctx": 8192}
    }).encode("utf-8")
    try:
        req = urllib.request.Request(
            OLLAMA_URL, data=payload,
            headers={"Content-Type": "application/json"}, method="POST"
        )
        with urllib.request.urlopen(req, timeout=120) as r:
            return json.loads(r.read()).get("message", {}).get("content", "No response.")
    except Exception as e:
        return (f"Ollama not reachable ({e}). "
                f"Make sure Ollama is running: ollama run gpt-oss:120b-cloud")


# ── PDF text ────────────────────────────────────────────────────────
def extract_pdf_text(path):
    try:
        from pdfminer.high_level import extract_text_to_fp
        from pdfminer.layout import LAParams
        buf = StringIO()
        with open(path, "rb") as f:
            extract_text_to_fp(f, buf, laparams=LAParams(), output_type="text", codec=None)
        return buf.getvalue()[:10000]
    except Exception as e:
        return f"[PDF extract failed: {e}]"


# ── API handlers ────────────────────────────────────────────────────
def api_stats(access_depts=None, is_admin: bool = False):
    conn = get_conn(); c = conn.cursor()
    access_filter = ""
    access_vals = []
    if not is_admin:
        access_where, access_vals = _doc_access_clause(access_depts, alias="documents")
        access_filter = f" WHERE {access_where}"
    # Dept tag counts — count how many docs affect each department
    dept_rows = c.execute(
        f"SELECT dept_tags FROM documents{access_filter} AND dept_tags IS NOT NULL AND dept_tags != '[]'"
        if access_filter else
        "SELECT dept_tags FROM documents WHERE dept_tags IS NOT NULL AND dept_tags != '[]'",
        access_vals
    ).fetchall()
    dept_counts = {}
    for row in dept_rows:
        try:
            tags = json.loads(row[0])
            for t in tags:
                dept_counts[t] = dept_counts.get(t, 0) + 1
        except Exception:
            pass
    base_from = f"FROM documents{access_filter}"
    data = {
        "total":         c.execute(f"SELECT COUNT(*) {base_from}", access_vals).fetchone()[0],
        "by_source":     {r[0]:r[1] for r in c.execute(f"SELECT source,COUNT(*) {base_from} GROUP BY source", access_vals)},
        "by_category":   [dict(r) for r in c.execute(f"SELECT category,COUNT(*) as count {base_from} GROUP BY category ORDER BY count DESC", access_vals)],
        "by_impact":     {r[0]:r[1] for r in c.execute(f"SELECT impact_level,COUNT(*) {base_from} GROUP BY impact_level", access_vals)},
        "by_ai_impact":  {r[0]:r[1] for r in c.execute(f"SELECT ai_impact_level,COUNT(*) {base_from} AND ai_impact_level IS NOT NULL GROUP BY ai_impact_level" if access_filter else "SELECT ai_impact_level,COUNT(*) FROM documents WHERE ai_impact_level IS NOT NULL GROUP BY ai_impact_level", access_vals)},
        "by_dept":       dept_counts,
        "analysed_count":c.execute(f"SELECT COUNT(*) {base_from} AND analysed_at IS NOT NULL" if access_filter else "SELECT COUNT(*) FROM documents WHERE analysed_at IS NOT NULL", access_vals).fetchone()[0],
        "unread_alerts": c.execute("SELECT COUNT(*) FROM alerts WHERE is_read=0").fetchone()[0],
        "new_this_week": c.execute(f"SELECT COUNT(*) {base_from} AND fetched_at>=datetime('now','-7 days')" if access_filter else "SELECT COUNT(*) FROM documents WHERE fetched_at>=datetime('now','-7 days')", access_vals).fetchone()[0],
    }
    conn.close(); return data

def api_documents(params, access_depts=None, user_id: int = 0, is_admin: bool = False):
    conn = get_conn(); conds=[]; vals=[]
    if params.get("source"):   conds.append("source=?");        vals.append(params["source"].upper())
    if params.get("category"): conds.append("category LIKE ?"); vals.append(f"%{params['category']}%")
    if params.get("impact"):   conds.append("impact_level=?");  vals.append(params["impact"])
    if params.get("ai_impact"):conds.append("ai_impact_level=?");vals.append(params["ai_impact"])
    if params.get("search"):   conds.append("title LIKE ?");     vals.append(f"%{params['search']}%")
    if params.get("dept"):     conds.append("dept_tags LIKE ?"); vals.append(f'%"{params["dept"]}"%')
    if not is_admin:
        access_where, access_vals = _doc_access_clause(access_depts, alias="documents")
        conds.append(access_where)
        vals.extend(access_vals)
    where = ("WHERE "+" AND ".join(conds)) if conds else ""
    limit = int(params.get("limit",2000)); offset = int(params.get("offset",0))
    total = conn.execute(f"SELECT COUNT(*) FROM documents {where}", vals).fetchone()[0]
    if user_id:
        rows = conn.execute(
            f"SELECT d.*, CASE WHEN udr.id IS NULL THEN 0 ELSE 1 END AS is_read "
            f"FROM documents d "
            f"LEFT JOIN user_doc_reads udr ON udr.doc_id=d.id AND udr.user_id=? "
            f"{where.replace('documents', 'd')} "
            f"ORDER BY CASE WHEN length(d.pub_date)=4 THEN d.pub_date||'-99-99' WHEN length(d.pub_date)=7 THEN d.pub_date||'-99' ELSE COALESCE(d.pub_date,'0000') END DESC, d.id DESC LIMIT ? OFFSET ?",
            [user_id] + vals + [limit, offset]
        ).fetchall()
    else:
        rows = conn.execute(
            f"SELECT * FROM documents {where} ORDER BY CASE WHEN length(pub_date)=4 THEN pub_date||'-99-99' WHEN length(pub_date)=7 THEN pub_date||'-99' ELSE COALESCE(pub_date,'0000') END DESC, id DESC LIMIT ? OFFSET ?",
            vals+[limit,offset]
        ).fetchall()
    conn.close(); return {"total":total,"documents":[dict(r) for r in rows]}

def api_document(doc_id, access_depts=None, user_id: int = 0, is_admin: bool = False):
    conn=get_conn()
    conds = ["d.id=?"]
    vals = [doc_id]
    if not is_admin:
        access_where, access_vals = _doc_access_clause(access_depts, alias="d")
        conds.append(access_where)
        vals.extend(access_vals)
    where = " WHERE " + " AND ".join(conds)
    if user_id:
        row=conn.execute(
            f"SELECT d.*, CASE WHEN udr.id IS NULL THEN 0 ELSE 1 END AS is_read "
            f"FROM documents d LEFT JOIN user_doc_reads udr ON udr.doc_id=d.id AND udr.user_id=? {where}",
            [user_id] + vals
        ).fetchone()
    else:
        row=conn.execute(f"SELECT d.* FROM documents d {where}", vals).fetchone()
    conn.close()
    return dict(row) if row else None

def api_document_text(doc_id, access_depts=None, is_admin: bool = False):
    conn=get_conn()
    conds = ["id=?"]
    vals = [doc_id]
    if not is_admin:
        access_where, access_vals = _doc_access_clause(access_depts, alias="documents")
        conds.append(access_where)
        vals.extend(access_vals)
    row=conn.execute(f"SELECT pdf_path FROM documents WHERE {' AND '.join(conds)}", vals).fetchone()
    conn.close()
    if not row or not row["pdf_path"] or not os.path.exists(row["pdf_path"]): return {"text":"","error":"PDF not downloaded."}
    return {"text":extract_pdf_text(row["pdf_path"]),"doc_id":doc_id}

def api_alerts(params):
    conn=get_conn()
    where="WHERE a.is_read=0" if params.get("unread_only")=="1" else ""
    rows=conn.execute(f"SELECT a.*,d.title as doc_title FROM alerts a LEFT JOIN documents d ON a.doc_id=d.id {where} ORDER BY a.created_at DESC LIMIT 50").fetchall()
    conn.close(); return {"alerts":[dict(r) for r in rows]}

def api_deadlines():
    conn=get_conn()
    conn.execute("UPDATE compliance_deadlines SET days_left=CAST(julianday(deadline)-julianday('now') AS INTEGER) WHERE status='pending'")
    conn.commit()
    rows=conn.execute("SELECT cd.*,d.title as doc_title FROM compliance_deadlines cd LEFT JOIN documents d ON cd.doc_id=d.id ORDER BY deadline ASC").fetchall()
    conn.close(); return {"deadlines":[dict(r) for r in rows]}

def api_scrape_jobs():
    conn=get_conn(); rows=conn.execute("SELECT * FROM scrape_jobs ORDER BY id").fetchall(); conn.close()
    return {"jobs":[dict(r) for r in rows]}

def _fetch_bytes(url: str, referer: str = "") -> bytes | None:
    """Fetch raw bytes from URL with proper headers. Handles Unicode URLs."""
    try:
        # Encode non-ASCII characters in the URL path (e.g. Hindi chars in IRDAI URLs)
        parsed = urllib.parse.urlparse(url)
        safe_path = urllib.parse.quote(parsed.path, safe="/:@!$&'()*+,;=")
        safe_url  = urllib.parse.urlunparse(parsed._replace(path=safe_path))

        req = urllib.request.Request(safe_url, headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/122.0.0.0 Safari/537.36",
            "Accept":     "application/pdf,text/html,*/*;q=0.8",
            "Referer":    referer or "https://irdai.gov.in/",
        })
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.read()
    except Exception as e:
        log.warning("  [PDF] fetch_bytes failed (%s): %s", url[:70], e)
        return None


def _find_pdf_in_html(html_bytes: bytes, page_url: str) -> str | None:
    """Scrape an HTML page to find the first PDF link."""
    try:
        from bs4 import BeautifulSoup as _BS
        soup = _BS(html_bytes.decode("utf-8", errors="replace"), "html.parser")
        for a in soup.find_all("a", href=True):
            h = a["href"]
            if h.lower().endswith(".pdf"):
                if h.startswith("http"):
                    return h
                return urllib.parse.urljoin(page_url, h)
    except Exception as e:
        log.warning("  [PDF] HTML parse failed: %s", e)
    return None


def _extract_text_from_bytes(pdf_bytes: bytes) -> str:
    """Run pdfminer on raw bytes. Returns extracted text or ''."""
    try:
        import io as _io
        from pdfminer.high_level import extract_text_to_fp
        from pdfminer.layout import LAParams
        buf = StringIO()
        extract_text_to_fp(_io.BytesIO(pdf_bytes), buf,
                           laparams=LAParams(), output_type="text", codec=None)
        return buf.getvalue()[:12000]
    except Exception as e:
        log.warning("  [PDF] pdfminer failed: %s", e)
        return ""


def fetch_pdf_on_demand(doc: dict) -> str:
    """
    Get PDF text for a document. Strategy:
      1. Already on disk → extract immediately (cached)
      2. URL ends in .pdf → fetch directly
      3. URL is an HTML page → scrape page to find PDF link → fetch that
      4. Anything else → return signal string so caller can tell user

    Returns:
      - text string (>80 chars) = success
      - "__NO_URL__"   = no URL in DB at all
      - "__NO_PDF__"   = fetched but couldn't find/read a PDF
    """
    # ── 1. Cached on disk ─────────────────────────────────
    if doc.get("pdf_path") and os.path.exists(doc["pdf_path"]):
        log.info("  [PDF] Cached: %s", doc["pdf_path"])
        return extract_pdf_text(doc["pdf_path"])

    url = (doc.get("url") or "").strip()
    if not url:
        return "__NO_URL__"

    referer = "https://www.sebi.gov.in/" if "sebi.gov.in" in url else "https://irdai.gov.in/"

    # ── 2. Direct PDF URL ─────────────────────────────────
    if url.lower().endswith(".pdf") or "%2F" in url.lower() and ".pdf" in url.lower():
        log.info("  [PDF] Direct fetch: %s", url[:80])
        pdf_bytes = _fetch_bytes(url, referer)
        if pdf_bytes and len(pdf_bytes) > 500 and pdf_bytes[:4] == b"%PDF":
            return _save_and_extract(doc, url, pdf_bytes)
        return "__NO_PDF__"

    # ── 3. HTML page — scrape it for a PDF link ───────────
    log.info("  [PDF] HTML page, scraping for PDF link: %s", url[:80])
    html_bytes = _fetch_bytes(url, referer)
    if not html_bytes:
        return "__NO_PDF__"

    # Check if server actually returned a PDF directly (some SEBI links redirect)
    if html_bytes[:4] == b"%PDF":
        log.info("  [PDF] Server returned PDF directly (redirect)")
        return _save_and_extract(doc, url, html_bytes)

    # Parse HTML to find PDF link
    pdf_url = _find_pdf_in_html(html_bytes, url)
    if not pdf_url:
        log.warning("  [PDF] No PDF link found on page: %s", url[:80])
        return "__NO_PDF__"

    log.info("  [PDF] Found PDF link: %s", pdf_url[:80])
    pdf_bytes = _fetch_bytes(pdf_url, referer)
    if not pdf_bytes or len(pdf_bytes) < 500:
        return "__NO_PDF__"

    return _save_and_extract(doc, pdf_url, pdf_bytes)


def _save_and_extract(doc: dict, pdf_url: str, pdf_bytes: bytes) -> str:
    """Save PDF to disk, cache path in DB, return extracted text."""
    safe_name = re.sub(r"[^\w\-]", "_", doc["title"][:50])
    dest = os.path.join(PDF_DIR, f"{doc['source']}_{doc['id']}_{safe_name}.pdf")
    try:
        with open(dest, "wb") as f:
            f.write(pdf_bytes)
        log.info("  [PDF] Saved %d KB → %s", len(pdf_bytes)//1024, os.path.basename(dest))
        # Cache in DB for instant next time
        try:
            c2 = get_conn()
            c2.execute("UPDATE documents SET pdf_path=?, url=? WHERE id=?",
                       (dest, pdf_url, doc["id"]))
            c2.commit(); c2.close()
        except Exception:
            pass
    except Exception as e:
        log.warning("  [PDF] Save failed: %s", e)
        dest = None

    text = _extract_text_from_bytes(pdf_bytes)
    if text:
        log.info("  [PDF] Extracted %d chars", len(text))
    return text if text else "__NO_PDF__"


# Month name → number
_MONTHS = {"jan":1,"feb":2,"mar":3,"apr":4,"may":5,"jun":6,
           "jul":7,"aug":8,"sep":9,"oct":10,"nov":11,"dec":12,
           "january":1,"february":2,"march":3,"april":4,"june":6,
           "july":7,"august":8,"september":9,"october":10,"november":11,"december":12}

def _extract_date_range(text: str):
    """
    Returns (date_from, date_to) as 'YYYY-MM-DD' strings, or (None, None).
    Handles: 'march 2025', 'jan to march 2023', 'may 2025', 'q1 2026', '2024', etc.
    """
    t = text.lower()

    # Quarter pattern: q1/q2/q3/q4 YYYY
    qm = re.search(r'\bq([1-4])\s+(\d{4})\b', t)
    if qm:
        q, yr = int(qm.group(1)), int(qm.group(2))
        m_start = (q-1)*3 + 1
        m_end   = q*3
        return f"{yr}-{m_start:02d}-01", f"{yr}-{m_end:02d}-31"

    # Range: "jan to march 2023" / "jan - mar 2023"
    rm = re.search(r'\b(jan\w*|feb\w*|mar\w*|apr\w*|may|jun\w*|jul\w*|aug\w*|sep\w*|oct\w*|nov\w*|dec\w*)'
                   r'\s*(?:to|-|through)\s*'
                   r'(jan\w*|feb\w*|mar\w*|apr\w*|may|jun\w*|jul\w*|aug\w*|sep\w*|oct\w*|nov\w*|dec\w*)'
                   r'\s+(\d{4})\b', t)
    if rm:
        m1 = _MONTHS.get(rm.group(1)[:3], 1)
        m2 = _MONTHS.get(rm.group(2)[:3], 12)
        yr = int(rm.group(3))
        return f"{yr}-{m1:02d}-01", f"{yr}-{m2:02d}-31"

    # Single month + year: "march 2025" / "may 2025"
    mm = re.search(r'\b(jan\w*|feb\w*|mar\w*|apr\w*|may|jun\w*|jul\w*|aug\w*|sep\w*|oct\w*|nov\w*|dec\w*)'
                   r'\s+(\d{4})\b', t)
    if mm:
        m = _MONTHS.get(mm.group(1)[:3], 1)
        yr = int(mm.group(2))
        return f"{yr}-{m:02d}-01", f"{yr}-{m:02d}-31"

    # Just a year: "in 2024" / "released 2023"
    ym = re.search(r'\bin\s+(\d{4})\b|\b(20\d{2})\s+notifications?\b', t)
    if ym:
        yr = int(ym.group(1) or ym.group(2))
        return f"{yr}-01-01", f"{yr}-12-31"

    return None, None


def _build_db_context(
    user_q: str,
    limit_kw: int = 6,
    limit_recent: int = 8,
    include_summaries: bool = False,
    access_depts=None,
    is_admin: bool = False
) -> str:
    """
    Build DB context string. Detects date ranges and source filters.
    Hard caps at 6000 chars to prevent Ollama OOM.
    """
    conn = get_conn()

    # Detect source filter from question
    q_lower = user_q.lower()
    source_filter = None
    if "irdai" in q_lower:
        source_filter = "IRDAI"
    elif "sebi" in q_lower:
        source_filter = "SEBI"
    elif "dfs" in q_lower:
        source_filter = "DFS"

    source_clause = "AND source=?" if source_filter else ""
    source_params = [source_filter] if source_filter else []
    access_clause = ""
    access_params = []
    if not is_admin:
        access_where, access_params = _doc_access_clause(access_depts, alias="documents")
        access_clause = f" AND {access_where}"

    date_from, date_to = _extract_date_range(user_q)
    date_docs = []

    if date_from and date_to:
        log.info("[db_ctx] Date range: %s → %s  source: %s", date_from, date_to, source_filter or "ALL")
        rows = conn.execute(
            f"SELECT id,title,source,category,pub_date,impact_level,impact_reason,ai_summary "
            f"FROM documents WHERE pub_date >= ? AND pub_date <= ? {source_clause}{access_clause} ORDER BY pub_date DESC LIMIT 60",
            [date_from, date_to] + source_params + access_params
        ).fetchall()
        date_docs = [dict(r) for r in rows]
        log.info("[db_ctx] Found %d docs", len(date_docs))

    # Keyword search
    keywords = list(set(re.findall(r"\w{4,}", user_q.lower())))[:limit_kw]
    skip = {'what','this','that','from','with','have','been','will','were','they',
            'there','their','about','which','when','2024','2025','2026','2023',
            'give','show','list','table','latest','recent','irdai','sebi',
            'january','february','march','april','june','july','august','september',
            'october','november','december','notifications','released','circulars'}
    keywords = [k for k in keywords if k not in skip]

    found_kw = []
    if keywords and not date_docs:
        clauses = " OR ".join("LOWER(title) LIKE ?" for _ in keywords)
        params  = [f"%{kw}%" for kw in keywords]
        found_kw = [dict(r) for r in conn.execute(
            f"SELECT id,title,source,category,pub_date,impact_level,impact_reason,ai_summary "
            f"FROM documents WHERE ({clauses}) {source_clause}{access_clause} ORDER BY pub_date DESC LIMIT 20",
            params + source_params + access_params
        ).fetchall()]

    # Detect if user asked for a specific number: "5 latest", "top 10", "latest 3"
    n_match = re.search(r'\b(\d+)\s+(?:latest|recent|top|docs?|documents?)\b|\b(?:latest|recent|top)\s+(\d+)\b', user_q.lower())
    requested_n = int(n_match.group(1) or n_match.group(2)) if n_match else None

    # When source filter is active, fetch more recent docs (that source may have few recent entries)
    # When user asks for N docs, fetch at least N
    effective_recent = max(
        limit_recent,
        30 if source_filter else 8,
        (requested_n or 0) + 5
    )

    recent = []
    if not date_docs:
        recent = [dict(r) for r in conn.execute(
            f"SELECT id,title,source,category,pub_date,impact_level,ai_summary "
            f"FROM documents WHERE 1=1 {source_clause}{access_clause} ORDER BY pub_date DESC LIMIT {effective_recent}",
            source_params + access_params
        ).fetchall()]
    conn.close()

    seen, all_docs = set(), []
    for d in date_docs + found_kw + recent:
        if d["id"] not in seen:
            seen.add(d["id"]); all_docs.append(d)

    if not all_docs:
        if date_from:
            return f"[No documents found in the database between {date_from} and {date_to}.]\n"
        return "[Database empty — scraper may not have run.]\n"

    if date_from:
        out = f"REGULATORY DATABASE — {len(date_docs)} document(s) found between {date_from[:7]} and {date_to[:7]}:\n"
    else:
        out = f"REGULATORY DATABASE — {len(all_docs)} relevant document(s):\n"

    for d in all_docs:
        line = f"[{d['source']}] {d['title']} | {d['pub_date'] or 'Unknown'} | Impact: {d['impact_level']}\n"
        if include_summaries and d.get("ai_summary"):
            line += f"  → {d['ai_summary'][:150]}\n"
        out += line
        # Hard cap: never send more than ~6000 chars of DB context to the model
        if len(out) > 6000:
            out += f"[... {len(all_docs) - all_docs.index(d) - 1} more docs truncated — ask for a specific date range or source to narrow results]\n"
            break
    return out + "\n"


def api_chat(body, access_depts=None, is_admin: bool = False):
    doc_ids  = body.get("doc_ids", [])
    doc_id   = body.get("doc_id")
    messages = body.get("messages", [])
    now      = datetime.datetime.now(datetime.timezone.utc).isoformat()

    all_ids = list(dict.fromkeys(i for i in ([doc_id] + doc_ids) if i))
    log.info("[chat] all_ids=%s  mode=%s", all_ids, "DOC" if all_ids else "GENERAL")

    # Always work on a copy so we don't mutate the original
    msgs = [dict(m) for m in messages]
    if not msgs:
        return {"reply": "No message received.", "model": OLLAMA_MODEL}

    # Context always goes into the LAST (most recent) user message
    last_idx = len(msgs) - 1

    if all_ids:
        # ── Doc-context mode: fetch PDF, answer strictly from it ─────
        conn = get_conn()
        context_parts = []
        access_sql = ""
        access_vals = []
        if not is_admin:
            access_where, access_vals = _doc_access_clause(access_depts, alias="documents")
            access_sql = f" AND {access_where}"
        for did in all_ids:
            doc = conn.execute(
                f"SELECT * FROM documents WHERE id=?{access_sql}",
                [did] + access_vals
            ).fetchone()
            if not doc:
                continue
            doc = dict(doc)
            part  = f"=== DOCUMENT: {doc['title']} ===\n"
            part += f"Source: {doc['source']} | Category: {doc['category']}\n"
            part += f"Date: {doc['pub_date'] or 'Unknown'} | Impact: {doc['impact_level']}\n"
            part += f"URL: {doc.get('url','')}\n"

            pdf_text = fetch_pdf_on_demand(doc)

            if pdf_text == "__NO_URL__":
                part += "\n[No URL stored — cannot fetch PDF.]\n"
            elif pdf_text == "__NO_PDF__":
                part += (
                    f"\n[This document's URL is an HTML page — no direct PDF available to read. "
                    f"Tell the user to open it directly: {doc.get('url','')}]\n"
                )
            elif pdf_text and len(pdf_text.strip()) > 80:
                part += f"\n--- DOCUMENT TEXT ---\n{pdf_text}\n--- END ---\n"
                log.info("  [chat] Doc %d: %d chars sent to model", did, len(pdf_text))
            else:
                part += f"\n[PDF fetch failed. Do NOT guess. Tell user to open: {doc.get('url','')}]\n"

            context_parts.append(part)
        conn.close()

        if context_parts:
            doc_block = "\n\n".join(context_parts)
            # Also get recent DB context so general questions still work
            db_snippet = _build_db_context(
                msgs[last_idx]["content"],
                limit_kw=4,
                limit_recent=5,
                access_depts=access_depts,
                is_admin=is_admin
            )
            prefix = (
                "=== PINNED DOCUMENT(S) FOR ANALYSIS ===\n"
                + doc_block
                + "\n\n=== REGULATORY DATABASE (recent + relevant) ===\n"
                + db_snippet
                + "\n=== USER QUESTION ===\n"
            )
            msgs[last_idx]["content"] = prefix + msgs[last_idx]["content"]

    else:
        # ── General mode ────────────────────────────────────
        db_block = _build_db_context(
            msgs[last_idx]["content"],
            limit_kw=6,
            limit_recent=8,
            access_depts=access_depts,
            is_admin=is_admin
        )
        prefix = (db_block + "\n--- USER QUESTION ---\n")
        msgs[last_idx]["content"] = prefix + msgs[last_idx]["content"]

    reply = call_ollama(msgs, system_prompt=SYSTEM_PROMPT_DOC if all_ids else SYSTEM_PROMPT_GENERAL)

    # Save to chat history for doc-context chats
    if all_ids:
        conn = get_conn()
        for did in all_ids:
            conn.execute(
                "INSERT INTO chat_history(doc_id,role,content,created_at) VALUES(?,?,?,?)",
                (did, "user", msgs[last_idx]["content"][:4000], now))
            conn.execute(
                "INSERT INTO chat_history(doc_id,role,content,created_at) VALUES(?,?,?,?)",
                (did, "assistant", reply[:4000], now))
        conn.commit()
        conn.close()

    return {"reply": reply, "model": OLLAMA_MODEL}

def api_summarise(doc_id):
    conn=get_conn(); doc=conn.execute("SELECT * FROM documents WHERE id=?",(doc_id,)).fetchone(); conn.close()
    if not doc: return {"error":"Not found"}
    doc=dict(doc); pdf_text=""
    if doc.get("pdf_path") and os.path.exists(doc["pdf_path"]): pdf_text=extract_pdf_text(doc["pdf_path"])
    prompt=(f"Summarise for the compliance team.\nTitle: {doc['title']}\n"
            f"Source: {doc['source']}\nCategory: {doc['category']}\nPublished: {doc['pub_date']}\n")
    if pdf_text: prompt+=f"\nPDF extract:\n{pdf_text[:4000]}\n"
    prompt+="Provide: (1) 3-4 sentence summary, (2) 3 key compliance actions, (3) teams affected."
    reply=call_ollama([{"role":"user","content":prompt}])
    conn=get_conn(); conn.execute("UPDATE documents SET ai_summary=? WHERE id=?",(reply,doc_id)); conn.commit(); conn.close()
    return {"summary":reply,"doc_id":doc_id}

def trigger_scrape(job_ids=None, full=False):
    def _run():
        try:
            sys.path.insert(0, BASE_DIR)
            from scraper import run_scrape, SINCE_DATE
            if full:
                since = SINCE_DATE
            else:
                since = (datetime.datetime.now(datetime.timezone.utc)
                         - datetime.timedelta(days=60)).strftime("%Y-%m-%d")
            log.info("[scrape] since=%s full=%s", since, full)

            # Snapshot existing IDs before scrape
            conn_before = get_conn()
            ids_before  = {r[0] for r in conn_before.execute("SELECT id FROM documents").fetchall()}
            conn_before.close()

            run_scrape(job_ids=job_ids, download_pdfs=False, since=since)

            # Find newly added docs and queue for AI analysis
            conn_after = get_conn()
            ids_after  = {r[0] for r in conn_after.execute("SELECT id FROM documents").fetchall()}
            conn_after.close()
            new_ids = sorted(ids_after - ids_before, reverse=True)

            if new_ids:
                log.info("[analyse] %d new docs queued for AI analysis", len(new_ids))
                try:
                    from analyse import run_for_new_docs
                    run_for_new_docs(new_ids)
                    # Create pending review rows for tagged departments
                    conn_r = get_conn()
                    for nid in new_ids:
                        row = conn_r.execute("SELECT dept_tags FROM documents WHERE id=?", (nid,)).fetchone()
                        if row and row[0] and row[0] != '[]':
                            try:
                                _ensure_reviews_for_doc(nid, json.loads(row[0]))
                            except Exception:
                                pass
                    conn_r.close()
                except Exception as ae:
                    log.error("[analyse] Auto-analysis failed: %s", ae)

        except Exception as e:
            log.error("Scrape error: %s", e)
    threading.Thread(target=_run, daemon=True).start()
    return {"status": "scrape_started"}


# ── Auth helpers ────────────────────────────────────────────────────
def _sha256(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()

def _check_credentials(username: str, password: str):
    """Returns user dict if valid, None otherwise."""
    conn = get_conn()
    row = conn.execute(
        "SELECT * FROM users WHERE username=? COLLATE NOCASE", (username,)
    ).fetchone()
    conn.close()
    if row and row["password_sha"] == _sha256(password):
        user = dict(row)
        user["access_depts"] = _access_depts_for_user(user)
        return user
    return None

def _new_session(user: dict) -> str:
    token = secrets.token_hex(32)
    _sessions[token] = {
        "user_id":      user.get("id"),
        "username":     user["username"],
        "role":         user["role"],
        "dept_name":    user.get("dept_name"),
        "access_depts": _access_depts_for_user(user),
        "expiry":       time.time() + SESSION_TTL
    }
    for t in [k for k, v in list(_sessions.items()) if v["expiry"] < time.time()]:
        _sessions.pop(t, None)
    return token

def _get_session(cookie_header: str):
    """Returns session dict or None."""
    if not cookie_header:
        return None
    for part in cookie_header.split(";"):
        part = part.strip()
        if part.startswith("policywatch_session="):
            token = part[len("policywatch_session="):]
            s = _sessions.get(token)
            if s and s["expiry"] > time.time():
                return s
    return None

def _valid_session(cookie_header: str) -> bool:
    return _get_session(cookie_header) is not None

def _is_admin(cookie_header: str) -> bool:
    s = _get_session(cookie_header)
    return s is not None and s.get("role") == ADMIN_ROLE

def _update_last_login(username: str):
    conn = get_conn()
    conn.execute("UPDATE users SET last_login=? WHERE username=? COLLATE NOCASE",
                 (datetime.datetime.now(datetime.timezone.utc).isoformat(), username))
    conn.commit(); conn.close()

# ── User management API ──────────────────────────────────────────────
def api_users_list():
    conn = get_conn()
    rows = conn.execute(
        "SELECT id,username,role,dept_name,access_depts,created_at,last_login FROM users ORDER BY id"
    ).fetchall()
    conn.close()
    users = []
    for row in rows:
        item = dict(row)
        item["access_depts"] = _access_depts_for_user(item)
        users.append(item)
    return {"users": users}

def api_user_add(body):
    username = (body.get("username") or "").strip()
    password = body.get("password", "")
    role     = body.get("role", USER_ROLE)
    dept     = (body.get("dept_name") or "").strip()
    access_depts = _normalize_access_depts(body.get("access_depts"), dept)
    if not username or not password:
        return {"error": "Username and password required"}
    if len(password) < 6:
        return {"error": "Password must be at least 6 characters"}
    if role not in (ADMIN_ROLE, USER_ROLE, DEPT_ROLE):
        role = USER_ROLE
    if role != ADMIN_ROLE and not access_depts:
        return {"error": "Select at least one department for non-admin users"}
    if role != ADMIN_ROLE and dept and dept not in access_depts:
        access_depts.insert(0, dept)
    dept = dept if dept in access_depts else (access_depts[0] if access_depts else None)
    try:
        conn = get_conn()
        conn.execute(
            "INSERT INTO users (username,password_sha,role,dept_name,access_depts,created_at) VALUES (?,?,?,?,?,?)",
            (username, _sha256(password), role, dept or None, json.dumps(access_depts),
             datetime.datetime.now(datetime.timezone.utc).isoformat())
        )
        conn.commit(); conn.close()
        log.info("[auth] User added: %s (role=%s dept=%s access=%s)", username, role, dept, access_depts)
        return {"ok": True}
    except Exception as e:
        return {"error": "Username already exists" if "UNIQUE" in str(e) else str(e)}

def api_user_update(user_id: int, body, requesting_username: str):
    username = (body.get("username") or "").strip()
    password = body.get("password", "")
    role     = body.get("role", USER_ROLE)
    dept     = (body.get("dept_name") or "").strip()
    access_depts = _normalize_access_depts(body.get("access_depts"), dept)
    if not username:
        return {"error": "Username required"}
    if password and len(password) < 6:
        return {"error": "Password must be at least 6 characters"}
    if role not in (ADMIN_ROLE, USER_ROLE, DEPT_ROLE):
        role = USER_ROLE
    if role != ADMIN_ROLE and not access_depts:
        return {"error": "Select at least one department for non-admin users"}
    if role != ADMIN_ROLE and dept and dept not in access_depts:
        access_depts.insert(0, dept)
    dept = dept if dept in access_depts else (access_depts[0] if access_depts else None)

    conn = get_conn()
    existing = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    if not existing:
        conn.close()
        return {"error": "User not found"}
    if existing["role"] == ADMIN_ROLE and role != ADMIN_ROLE:
        admin_count = conn.execute("SELECT COUNT(*) FROM users WHERE role=?", (ADMIN_ROLE,)).fetchone()[0]
        if admin_count <= 1:
            conn.close()
            return {"error": "Cannot remove the last admin account"}
    try:
        if password:
            conn.execute(
                "UPDATE users SET username=?, role=?, dept_name=?, access_depts=?, password_sha=? WHERE id=?",
                (username, role, dept or None, json.dumps(access_depts), _sha256(password), user_id)
            )
        else:
            conn.execute(
                "UPDATE users SET username=?, role=?, dept_name=?, access_depts=? WHERE id=?",
                (username, role, dept or None, json.dumps(access_depts), user_id)
            )
        conn.commit()
    except Exception as e:
        conn.close()
        return {"error": "Username already exists" if "UNIQUE" in str(e) else str(e)}
    conn.close()

    _refresh_sessions_for_user_id(user_id)
    log.info("[auth] User updated: %s (role=%s dept=%s access=%s)", username, role, dept, access_depts)
    return {"ok": True}


# ── Review API ───────────────────────────────────────────────────────
DEPARTMENTS = [
    "Compliance","Legal","Actuarial","Finance","HR","IT","Operations",
    "Distribution","Risk Management","Investment","Underwriting",
    "Customer Service","Marketing","Audit","Product Development"
]

DEPT_SUBFUNCTIONS = {
    "Compliance":         ["Product Compliance","AML/CFT","Reporting & Returns","Licensing","General"],
    "Legal":              ["Contracts","Litigation","Regulatory Affairs","Corporate Law","General"],
    "Actuarial":          ["Pricing","Reserving","Mortality & Morbidity","Valuation","General"],
    "Finance":            ["Accounts & Reporting","Taxation","Budgeting","Audit Support","General"],
    "HR":                 ["Recruitment","Compensation & Benefits","Training","Policy & Compliance","General"],
    "IT":                 ["Systems & Infrastructure","Data Security","Application Development","Digital","General"],
    "Operations":         ["Claims","Policy Servicing","Underwriting Ops","Process Improvement","General"],
    "Distribution":       ["Agency","Bancassurance","Digital Sales","Broker Management","General"],
    "Risk Management":    ["Operational Risk","Market Risk","Credit Risk","Compliance Risk","General"],
    "Investment":         ["Equity","Fixed Income","ALM","Portfolio Management","General"],
    "Underwriting":       ["Life Underwriting","Health Underwriting","Reinsurance","Risk Assessment","General"],
    "Customer Service":   ["Grievance Redressal","Policy Servicing","NPS","Contact Centre","General"],
    "Marketing":          ["Brand","Digital Marketing","Product Marketing","Communications","General"],
    "Audit":              ["Internal Audit","Statutory Audit","Risk-Based Audit","Compliance Audit","General"],
    "Product Development":["Life Products","Health Products","ULIP","Regulatory Filings","General"],
}

def _normalize_access_depts(raw, fallback_dept: str = ""):
    if isinstance(raw, str):
        txt = raw.strip()
        if not txt:
            items = []
        else:
            try:
                parsed = json.loads(txt)
                items = parsed if isinstance(parsed, list) else [txt]
            except Exception:
                items = [p.strip() for p in txt.split(",") if p.strip()]
    elif isinstance(raw, list):
        items = raw
    else:
        items = []
    if fallback_dept and fallback_dept not in items:
        items.append(fallback_dept)
    seen = set()
    clean = []
    for dept in items:
        if not isinstance(dept, str):
            continue
        dept = dept.strip()
        if dept in DEPARTMENTS and dept not in seen:
            seen.add(dept)
            clean.append(dept)
    return clean

def _access_depts_for_user(row_or_dict):
    if not row_or_dict:
        return []
    dept_name = (row_or_dict.get("dept_name") or "").strip() if isinstance(row_or_dict, dict) else (row_or_dict["dept_name"] or "").strip()
    raw = row_or_dict.get("access_depts") if isinstance(row_or_dict, dict) else row_or_dict["access_depts"]
    return _normalize_access_depts(raw, dept_name)

def _doc_access_clause(allowed_depts, alias: str = "documents"):
    allowed = _normalize_access_depts(allowed_depts)
    if not allowed:
        return "1=0", []
    col = f"COALESCE({alias}.dept_tags,'[]')"
    clause = " OR ".join([f"{col} LIKE ?" for _ in allowed])
    params = [f'%"{dept}"%' for dept in allowed]
    return f"({clause})", params

def _mark_doc_opened(user_id: int, doc_id: int):
    if not user_id or not doc_id:
        return
    conn = get_conn()
    try:
        conn.execute(
            "INSERT OR IGNORE INTO user_doc_reads (user_id, doc_id, opened_at) VALUES (?,?,?)",
            (user_id, doc_id, datetime.datetime.now(datetime.timezone.utc).isoformat())
        )
        conn.commit()
    finally:
        conn.close()

def _refresh_sessions_for_user(username: str):
    conn = get_conn()
    row = conn.execute(
        "SELECT * FROM users WHERE username=? COLLATE NOCASE", (username,)
    ).fetchone()
    conn.close()
    if not row:
        return
    payload = dict(row)
    access_depts = _access_depts_for_user(payload)
    for token, sess in list(_sessions.items()):
        if sess.get("username", "").lower() == username.lower():
            sess["role"] = payload["role"]
            sess["dept_name"] = payload.get("dept_name")
            sess["access_depts"] = access_depts
            sess["user_id"] = payload["id"]

def _refresh_sessions_for_user_id(user_id: int):
    conn = get_conn()
    row = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    conn.close()
    if not row:
        return
    payload = dict(row)
    access_depts = _access_depts_for_user(payload)
    for token, sess in list(_sessions.items()):
        if sess.get("user_id") == user_id or sess.get("username", "").lower() == payload["username"].lower():
            sess["role"] = payload["role"]
            sess["dept_name"] = payload.get("dept_name")
            sess["access_depts"] = access_depts
            sess["user_id"] = payload["id"]
            sess["username"] = payload["username"]


def _ensure_reviews_for_doc(doc_id: int, dept_tags: list):
    """Create pending review rows for a doc for all its tagged departments."""
    conn = get_conn()
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    for dept in dept_tags:
        try:
            conn.execute(
                "INSERT OR IGNORE INTO doc_reviews (doc_id,dept_name,status,created_at) VALUES (?,?,?,?)",
                (doc_id, dept, "pending", now)
            )
        except Exception:
            pass
    conn.commit(); conn.close()


def api_whats_new(dept_name: str):
    """
    Returns docs for a department's What's New view.
    Pending docs first (bold), reviewed docs after (faded).
    """
    conn = get_conn()
    # Get all docs tagged to this dept
    rows = conn.execute("""
        SELECT d.*, r.status, r.reviewer, r.remarks, r.reviewed_at, r.id as review_id
        FROM documents d
        LEFT JOIN doc_reviews r ON d.id = r.doc_id AND r.dept_name = ?
        WHERE COALESCE(d.dept_tags,'[]') LIKE ?
        ORDER BY
            CASE WHEN r.status = 'pending' OR r.status IS NULL THEN 0 ELSE 1 END,
            CASE WHEN length(d.pub_date)=4 THEN d.pub_date||'-99-99'
                 WHEN length(d.pub_date)=7 THEN d.pub_date||'-99'
                 ELSE COALESCE(d.pub_date,'0000') END DESC,
            d.id DESC
    """, (dept_name, f'%"{dept_name}"%')).fetchall()
    conn.close()

    docs = []
    for r in rows:
        d = dict(r)
        # Auto-create review row if missing
        if d.get("review_id") is None:
            _ensure_reviews_for_doc(d["id"], [dept_name])
            d["status"] = "pending"
        docs.append(d)
    return {"docs": docs, "dept": dept_name}


def api_review_doc(body, reviewer_dept: str):
    """Mark a doc as reviewed by a department."""
    doc_id   = body.get("doc_id")
    status   = body.get("status", "reviewed")
    reviewer = (body.get("reviewer") or "").strip()
    remarks  = (body.get("remarks") or "").strip()

    if not doc_id:
        return {"error": "doc_id required"}
    if status not in ("reviewed", "pending", "flagged"):
        return {"error": "Invalid status"}
    if status == "reviewed" and not reviewer:
        return {"error": "Reviewer name required"}

    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    conn = get_conn()
    # Upsert review row
    conn.execute("""
        INSERT INTO doc_reviews (doc_id, dept_name, status, reviewer, remarks, reviewed_at, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(doc_id, dept_name) DO UPDATE SET
            status=excluded.status,
            reviewer=excluded.reviewer,
            remarks=excluded.remarks,
            reviewed_at=excluded.reviewed_at
    """, (doc_id, reviewer_dept, status, reviewer or None, remarks or None,
          now if status == "reviewed" else None, now))
    conn.commit(); conn.close()
    log.info("[review] Doc %d marked %s by %s (%s)", doc_id, status, reviewer, reviewer_dept)
    return {"ok": True}


def api_admin_reviews():
    """Admin view — full review status across all departments."""
    conn = get_conn()

    # Stats per department
    dept_stats = {}
    for dept in DEPARTMENTS:
        total = conn.execute(
            "SELECT COUNT(DISTINCT d.id) FROM documents d WHERE d.dept_tags LIKE ?",
            (f'%"{dept}"%',)
        ).fetchone()[0]
        done = conn.execute(
            "SELECT COUNT(*) FROM doc_reviews WHERE dept_name=? AND status='reviewed'",
            (dept,)
        ).fetchone()[0]
        flagged = conn.execute(
            "SELECT COUNT(*) FROM doc_reviews WHERE dept_name=? AND status='flagged'",
            (dept,)
        ).fetchone()[0]
        dept_stats[dept] = {"total": total, "reviewed": done, "pending": total - done, "flagged": flagged}

    # Recent reviews
    recent = conn.execute("""
        SELECT r.*, d.title, d.source, d.pub_date, d.ai_impact_level, d.impact_level
        FROM doc_reviews r
        JOIN documents d ON r.doc_id = d.id
        WHERE r.status != 'pending'
        ORDER BY r.reviewed_at DESC LIMIT 50
    """).fetchall()

    # Overdue — pending docs older than 7 days with no review
    overdue = conn.execute("""
        SELECT d.id, d.title, d.source, d.pub_date, d.ai_impact_level, r.dept_name
        FROM documents d
        JOIN doc_reviews r ON d.id = r.doc_id
        WHERE r.status = 'pending'
        AND d.fetched_at < datetime('now', '-7 days')
        ORDER BY d.pub_date DESC LIMIT 100
    """).fetchall()

    conn.close()
    return {
        "dept_stats":   dept_stats,
        "recent":       [dict(r) for r in recent],
        "overdue":      [dict(r) for r in overdue],
    }

def api_user_delete(user_id: int, requesting_username: str):
    conn = get_conn()
    row = conn.execute("SELECT username,role FROM users WHERE id=?", (user_id,)).fetchone()
    if not row:
        conn.close(); return {"error": "User not found"}
    if row["username"].lower() == requesting_username.lower():
        conn.close(); return {"error": "Cannot delete your own account"}
    # Prevent deleting last admin
    if row["role"] == ADMIN_ROLE:
        admin_count = conn.execute("SELECT COUNT(*) FROM users WHERE role=?", (ADMIN_ROLE,)).fetchone()[0]
        if admin_count <= 1:
            conn.close(); return {"error": "Cannot delete the last admin account"}
    conn.execute("DELETE FROM users WHERE id=?", (user_id,))
    conn.commit(); conn.close()
    for token, sess in list(_sessions.items()):
        if sess.get("username", "").lower() == row["username"].lower():
            _sessions.pop(token, None)
    log.info("[auth] User deleted: %s", row["username"])
    return {"ok": True}

def api_change_password(body, requesting_username: str, is_admin: bool):
    target   = (body.get("username") or requesting_username).strip()
    old_pass = body.get("old_password", "")
    new_pass = body.get("new_password", "")
    if not new_pass or len(new_pass) < 6:
        return {"error": "New password must be at least 6 characters"}
    # Non-admins can only change their own password and must provide old password
    if not is_admin or target.lower() == requesting_username.lower():
        if not _check_credentials(requesting_username, old_pass):
            return {"error": "Current password is incorrect"}
    conn = get_conn()
    row = conn.execute("SELECT id FROM users WHERE username=? COLLATE NOCASE", (target,)).fetchone()
    if not row:
        conn.close(); return {"error": "User not found"}
    conn.execute("UPDATE users SET password_sha=? WHERE username=? COLLATE NOCASE",
                 (_sha256(new_pass), target))
    conn.commit(); conn.close()
    log.info("[auth] Password changed for: %s", target)
    return {"ok": True}

LOGIN_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Policy Insights - Sign In</title>
<link href="https://fonts.googleapis.com/css2?family=Playfair+Display:wght@600;700&family=Inter:wght@300;400;500;600;700&display=swap" rel="stylesheet"/>
<style>
*{margin:0;padding:0;box-sizing:border-box}
:root{--w:#fff;--off:#f9f8f7;--b:#e8e6e1;--t:#1a1916;--t2:#4a4845;--t3:#8a8784;--accent:#1a3a6b;--blue:#2563eb;--red:#dc2626;--sh:0 4px 24px rgba(0,0,0,.08)}
body{font-family:'Inter',sans-serif;background:var(--off);min-height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:20px}
.card{background:var(--w);border:1px solid var(--b);border-radius:16px;padding:40px;width:100%;max-width:400px;box-shadow:var(--sh)}
.brand{text-align:center;margin-bottom:32px}
.brand-eye{font-size:9px;letter-spacing:2.5px;text-transform:uppercase;color:var(--t3);margin-bottom:6px}
.brand-name{font-family:'Playfair Display',serif;font-size:26px;letter-spacing:-.3px;color:var(--t)}
.brand-name .pi{color:var(--accent)}.brand-name .dot{color:var(--blue)}.brand-name .pw{color:var(--t)}
.brand-sub{font-size:12px;color:var(--t3);margin-top:6px}
.divider{border:none;border-top:1px solid var(--b);margin:0 0 28px}
.field{margin-bottom:18px}
label{display:block;font-size:12px;font-weight:500;color:var(--t2);margin-bottom:6px;letter-spacing:.3px}
input{width:100%;padding:10px 14px;border:1.5px solid var(--b);border-radius:8px;font-family:'Inter',sans-serif;font-size:14px;color:var(--t);background:var(--off);outline:none;transition:border-color .15s,box-shadow .15s}
input:focus{border-color:var(--blue);background:#fff;box-shadow:0 0 0 3px rgba(37,99,235,.08)}
.btn{width:100%;padding:11px;background:var(--accent);color:#fff;border:none;border-radius:8px;font-family:'Inter',sans-serif;font-size:14px;font-weight:600;cursor:pointer;transition:background .15s;letter-spacing:.3px;margin-top:4px}
.btn:hover{background:#152e56}
.btn:active{transform:scale(.99)}
.error{background:#fef2f2;border:1px solid #fecaca;color:var(--red);border-radius:8px;padding:10px 14px;font-size:13px;margin-bottom:18px;display:flex;align-items:center;gap:8px}
.error::before{content:'!';font-size:14px;font-weight:700}
.footer{text-align:center;margin-top:20px;font-size:11.5px;color:var(--t3)}
.logo-badge{width:56px;height:56px;border-radius:50%;margin:0 auto 14px;background:var(--acl);border:1px solid var(--b);display:flex;align-items:center;justify-content:center;font-weight:700;color:var(--accent);font-family:'Inter',sans-serif;letter-spacing:.4px}
</style>
</head>
<body>
<div class="card">
  <div class="brand">
    <div class="logo-badge">PI</div>
    <div class="brand-eye">Policy Insights</div>
    <div class="brand-name"><span class="pi">Policy</span><span class="dot">.</span><span class="pw">Insights</span></div>
    <div class="brand-sub">Regulatory Intelligence Platform</div>
  </div>
  <hr class="divider"/>
  {error_block}
  <form method="POST" action="{base_path}/login" autocomplete="on">
    <div class="field">
      <label for="username">Username</label>
      <input type="text" id="username" name="username" placeholder="Enter username" autofocus autocomplete="username" required/>
    </div>
    <div class="field">
      <label for="password">Password</label>
      <input type="password" id="password" name="password" placeholder="Enter password" autocomplete="current-password" required/>
    </div>
    <button type="submit" class="btn">Sign In -></button>
  </form>
</div>
<div class="footer">Internal use only | Policy Insights | {year}</div>
</body>
</html>"""


# ── HTTP Handler ────────────────────────────────────────────────────
BASE_PATH = "/policyinsights"
RE_DOC        = re.compile(r"^/api/documents/(\d+)$")
RE_DOC_TEXT   = re.compile(r"^/api/documents/(\d+)/text$")
RE_SUMMARISE  = re.compile(r"^/api/summarise/(\d+)$")
RE_ALERT_RD   = re.compile(r"^/api/alerts/(\d+)/read$")


def _app_url(path="/"):
    path = path or "/"
    if not path.startswith("/"):
        path = "/" + path
    if path == "/":
        return BASE_PATH + "/"
    return BASE_PATH + path


def _normalize_request_path(raw_path):
    parsed = urllib.parse.urlparse(raw_path)
    req_path = parsed.path.rstrip("/") or "/"
    if req_path == BASE_PATH:
        return parsed, True, "/"
    if req_path.startswith(BASE_PATH + "/"):
        return parsed, True, req_path[len(BASE_PATH):] or "/"
    return parsed, False, req_path


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        if args and '/api/stats' in str(args[0]):
            return
        log.info("%s - %s", self.address_string(), fmt % args)

    def _cors(self):
        self.send_header("Access-Control-Allow-Origin","*")
        self.send_header("Access-Control-Allow-Methods","GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers","Content-Type")

    def _is_authed(self):
        return _valid_session(self.headers.get("Cookie",""))

    def _redirect(self, location):
        self.send_response(302)
        self.send_header("Location", location)
        self.end_headers()

    def _send_login(self, error=False):
        error_block = '<div class="error">Incorrect username or password. Please try again.</div>' if error else ''
        html = (LOGIN_HTML
            .replace("{error_block}", error_block)
            .replace("{year}", str(datetime.datetime.now().year))
            .replace("{base_path}", BASE_PATH))
        body = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, data, status=200):
        body=json.dumps(data,default=str).encode("utf-8")
        self.send_response(status); self.send_header("Content-Type","application/json; charset=utf-8")
        self.send_header("Content-Length",str(len(body))); self._cors(); self.end_headers(); self.wfile.write(body)

    def send_file(self, path, ctype):
        try:
            data=open(path,"rb").read()
            self.send_response(200); self.send_header("Content-Type",ctype)
            self.send_header("Content-Length",str(len(data))); self._cors(); self.end_headers(); self.wfile.write(data)
        except FileNotFoundError: self.send_json({"error":"Not found"},404)

    def do_OPTIONS(self):
        self.send_response(200); self._cors(); self.end_headers()

    def do_GET(self):
        p, under_base, path = _normalize_request_path(self.path)
        qs = dict(urllib.parse.parse_qsl(p.query))

        if p.path == BASE_PATH:
            return self._redirect(_app_url("/"))
        if path == "/" and not under_base:
            return self._redirect(_app_url("/"))
        if not under_base and path in {"/login", "/logout", "/logo.png", "/ilogo.png", "/slogo.png", "/dlogo.png"}:
            return self._redirect(_app_url(path))

        # Public routes - no auth needed
        if path == "/login":
            return self._send_login()
        if path == "/logo.png":
            return self.send_file(os.path.join(BASE_DIR, "logo.png"), "image/png")
        if path == "/ilogo.png":
            return self.send_file(os.path.join(BASE_DIR, "ilogo.png"), "image/png")
        if path == "/slogo.png":
            return self.send_file(os.path.join(BASE_DIR, "slogo.png"), "image/png")
        if path == "/dlogo.png":
            return self.send_file(os.path.join(BASE_DIR, "dlogo.png"), "image/png")
        if path == "/logout":
            # Clear cookie and redirect to login
            self.send_response(302)
            self.send_header("Location", _app_url("/login"))
            self.send_header("Set-Cookie", f"policywatch_session=; Path={BASE_PATH}; Max-Age=0; HttpOnly; SameSite=Lax")
            self.end_headers()
            return

        # All other routes require auth
        if not self._is_authed():
            if path.startswith("/api/"):
                return self.send_json({"error": "Unauthorized", "redirect": _app_url("/login")}, 401)
            return self._redirect(_app_url("/login"))

        s = _get_session(self.headers.get("Cookie",""))
        is_admin = s.get("role") == ADMIN_ROLE
        access_depts = _normalize_access_depts(s.get("access_depts"), s.get("dept_name",""))
        user_id = int(s.get("user_id") or 0)

        if path in ("", "/"):  return self.send_file(INDEX_HTML,"text/html; charset=utf-8")
        if path=="/api/stats": return self.send_json(api_stats(access_depts=access_depts, is_admin=is_admin))
        if path=="/api/documents":
            return self.send_json(api_documents(qs, access_depts=access_depts, user_id=user_id, is_admin=is_admin))
        if path=="/api/alerts": return self.send_json(api_alerts(qs))
        if path=="/api/deadlines": return self.send_json(api_deadlines())
        if path=="/api/scrape_jobs": return self.send_json(api_scrape_jobs())
        if path=="/api/departments":
            # Return list of departments with doc counts
            conn = get_conn()
            if is_admin:
                rows = conn.execute(
                    "SELECT dept_tags FROM documents WHERE dept_tags IS NOT NULL AND dept_tags != '[]'"
                ).fetchall()
            else:
                access_where, access_vals = _doc_access_clause(access_depts, alias="documents")
                rows = conn.execute(
                    f"SELECT dept_tags FROM documents WHERE {access_where} AND dept_tags IS NOT NULL AND dept_tags != '[]'",
                    access_vals
                ).fetchall()
            conn.close()
            counts = {}
            for row in rows:
                try:
                    for t in json.loads(row[0]):
                        counts[t] = counts.get(t, 0) + 1
                except Exception:
                    pass
            return self.send_json({"departments": counts})
        if path=="/api/me":
            return self.send_json({
                "username": s["username"],
                "role": s["role"],
                "dept_name": s.get("dept_name"),
                "access_depts": access_depts
            })
        if path=="/api/users":
            if not is_admin:
                return self.send_json({"error":"Admin only"},403)
            return self.send_json(api_users_list())
        if path=="/api/whats-new":
            dept = qs.get("dept") or s.get("dept_name","") or (access_depts[0] if access_depts else "")
            if not dept:
                return self.send_json({"error":"No department"}, 400)
            if not is_admin and dept not in access_depts:
                return self.send_json({"error":"Department access denied"}, 403)
            return self.send_json(api_whats_new(dept))
        if path=="/api/admin/reviews":
            if not is_admin:
                return self.send_json({"error":"Admin only"},403)
            return self.send_json(api_admin_reviews())
        if path=="/api/subfunctions":
            return self.send_json({"subfunctions": DEPT_SUBFUNCTIONS})
        m=RE_DOC.match(path)
        if m:
            doc_id = int(m.group(1))
            doc=api_document(doc_id, access_depts=access_depts, user_id=user_id, is_admin=is_admin)
            if doc and user_id:
                _mark_doc_opened(user_id, doc_id)
                doc["is_read"] = 1
            return self.send_json(doc if doc else {"error":"Not found"},200 if doc else 404)
        m=RE_DOC_TEXT.match(path)
        if m:
            return self.send_json(api_document_text(int(m.group(1)), access_depts=access_depts, is_admin=is_admin))
        self.send_json({"error":"Not found"},404)

    def do_POST(self):
        _parsed, _under_base, path = _normalize_request_path(self.path)
        length = int(self.headers.get("Content-Length", 0))


        # Login handler - public
        if path == "/login":
            raw = self.rfile.read(length).decode("utf-8") if length else ""
            params = dict(urllib.parse.parse_qsl(raw))
            username = params.get("username","").strip()
            password = params.get("password","")
            user = _check_credentials(username, password)
            if user:
                token = _new_session(user)
                _update_last_login(user["username"])
                log.info("[auth] Login: %s (role=%s) from %s", user["username"], user["role"], self.address_string())
                self.send_response(302)
                self.send_header("Location", _app_url("/"))
                self.send_header("Set-Cookie",
                    f"policywatch_session={token}; Path={BASE_PATH}; Max-Age={SESSION_TTL}; HttpOnly; SameSite=Lax")
                self.end_headers()
            else:
                log.warning("[auth] Failed login from %s - user: %r", self.address_string(), username)
                self._send_login(error=True)
            return

        # All other POST routes require auth
        if not self._is_authed():
            return self.send_json({"error": "Unauthorized"}, 401)

        session = _get_session(self.headers.get("Cookie",""))
        me = session["username"]
        is_admin = session["role"] == ADMIN_ROLE
        access_depts = _normalize_access_depts(session.get("access_depts"), session.get("dept_name",""))

        body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}

        # User management (admin only)
        if path == "/api/users" and is_admin:
            return self.send_json(api_users_list())
        if path == "/api/users/add" and is_admin:
            return self.send_json(api_user_add(body))
        m = re.match(r"^/api/users/(\d+)/update$", path)
        if m and is_admin:
            return self.send_json(api_user_update(int(m.group(1)), body, me))
        if path == "/api/users/change_password":
            return self.send_json(api_change_password(body, me, is_admin))
        if path == "/api/review":
            dept = (body.get("dept_name") or session.get("dept_name","") or (access_depts[0] if access_depts else "")).strip()
            if not dept:
                return self.send_json({"error":"No department"}, 400)
            if not is_admin and dept not in access_depts:
                return self.send_json({"error":"Department access denied"}, 403)
            return self.send_json(api_review_doc(body, dept))

        m = re.match(r"^/api/users/(\d+)/delete$", path)
        if m and is_admin:
            return self.send_json(api_user_delete(int(m.group(1)), me))

        # Return 403 if non-admin tries admin routes
        if path.startswith("/api/users"):
            return self.send_json({"error": "Admin access required"}, 403)

        if path=="/api/chat":
            return self.send_json(api_chat(body, access_depts=access_depts, is_admin=is_admin))
        if path=="/api/scrape": return self.send_json(trigger_scrape(body.get("job_ids"), full=bool(body.get("full"))))
        m=RE_SUMMARISE.match(path)
        if m:
            doc = api_document(int(m.group(1)), access_depts=access_depts, is_admin=is_admin)
            if not doc:
                return self.send_json({"error":"Not found"},404)
            return self.send_json(api_summarise(int(m.group(1))))
        m=RE_ALERT_RD.match(path)
        if m:
            conn=get_conn(); conn.execute("UPDATE alerts SET is_read=1 WHERE id=?",(int(m.group(1)),)); conn.commit(); conn.close()
            return self.send_json({"ok":True})
        self.send_json({"error":"Not found"},404)


# ── Main ────────────────────────────────────────────────────────────
if __name__ == "__main__":
    import socket
    init_db()
    def _sched():
        while True:
            time.sleep(6*3600)
            log.info("Scheduled scrape")
            trigger_scrape()
    threading.Thread(target=_sched,daemon=True).start()

    # Get local network IP for sharing
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
    except Exception:
        local_ip = "localhost"

    httpd=HTTPServer(("0.0.0.0",PORT),Handler)
    log.info("="*52)
    log.info("  Policy Insights  ->  http://localhost:%d%s/", PORT, BASE_PATH)
    log.info("  Network access   ->  http://%s:%d%s/", local_ip, PORT, BASE_PATH)
    log.info("  Login: Admin / Hsbc@123")
    log.info("  Model : %s",OLLAMA_MODEL)
    log.info("  DB    : %s",DB_PATH)
    log.info("="*52)
    try: httpd.serve_forever()
    except KeyboardInterrupt: log.info("Stopped.")
