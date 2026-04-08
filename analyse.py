"""
Policy Insights — Department Impact Analyser
═══════════════════════════════════════════════════════════════════════
Processes regulatory PDFs through Ollama AI to produce:
  • AI-determined impact level (High / Medium / Low) with reasoning
  • Department tags — which of 15 departments are affected
  • Per-department impact analysis — what specifically changes for each dept

CHUNKING STRATEGY (handles 100+ page PDFs):
  Large PDFs are split into ~4000-char chunks.
  Each chunk is summarised individually (fast).
  All chunk summaries are combined into a "master summary".
  Final analysis runs on the master summary — so the AI always sees
  the full document, just in condensed form.

RUN:
  python analyse.py                    # analyse last 40 docs (quick test)
  python analyse.py --all              # analyse every unanalysed doc
  python analyse.py --id 42            # analyse one specific doc by id
  python analyse.py --rerun            # re-analyse even already-analysed docs
  python analyse.py --all --rerun      # redo everything from scratch

CALLED AUTOMATICALLY by server.py after every scrape (for new docs only).
═══════════════════════════════════════════════════════════════════════
"""

import os, re, sys, json, time, sqlite3, logging, datetime, textwrap
import urllib.request, urllib.parse
from io import StringIO

BASE_DIR   = os.path.dirname(os.path.abspath(__file__))
DB_PATH    = os.path.join(BASE_DIR, "policywatch.db")
PDF_DIR    = os.path.join(BASE_DIR, "pdfs")
OLLAMA_URL = "http://localhost:11434/api/chat"
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "gpt-oss:120b-cloud")

logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] %(levelname)s  %(message)s",
    handlers=[logging.StreamHandler()]
)
log = logging.getLogger("analyser")

# ── Department master list ──────────────────────────────────────────
DEPARTMENTS = [
    "Compliance","Legal","Actuarial","Finance","HR","IT","Operations",
    "Distribution","Risk Management","Investment","Underwriting",
    "Customer Service","Marketing","Audit","Product Development",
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

DEPT_STR = ", ".join(DEPARTMENTS)

# ── Chunking config ─────────────────────────────────────────────────
CHUNK_SIZE      = 4000   # chars per chunk
CHUNK_OVERLAP   = 200    # overlap between chunks to avoid losing context
MAX_CHUNKS      = 20     # cap — beyond this we only use first+last+middle
SUMMARY_MAX     = 8000   # max chars of combined summaries sent to final analysis


# ── DB helpers ──────────────────────────────────────────────────────
def get_conn():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def ensure_columns():
    """Add analysis columns to documents table if they don't exist yet."""
    conn = get_conn()
    c = conn.cursor()
    existing = {r[1] for r in c.execute("PRAGMA table_info(documents)").fetchall()}
    additions = {
        "ai_impact_level":   "TEXT",
        "ai_impact_reason":  "TEXT",
        "dept_tags":         "TEXT DEFAULT '[]'",
        "dept_impact":       "TEXT DEFAULT '{}'",
        "dept_subfuncs":     "TEXT DEFAULT '{}'",   # JSON: dept → [subfunction, ...]
        "analysed_at":       "TEXT",
        "analysis_version":  "INTEGER DEFAULT 0",
    }
    for col, dtype in additions.items():
        if col not in existing:
            c.execute(f"ALTER TABLE documents ADD COLUMN {col} {dtype}")
            log.info("Added column: %s", col)
    conn.commit(); conn.close()


# ── PDF fetch helpers ───────────────────────────────────────────────

# Multiple User-Agent strings to rotate — some government sites block repeated same UA
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:124.0) Gecko/20100101 Firefox/124.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.3 Safari/605.1.15",
]
_ua_idx = 0

def _fetch_bytes(url: str, referer: str = "", retries: int = 3, accept_pdf: bool = False) -> bytes | None:
    """Fetch URL bytes with retry, header rotation, and URL encoding."""
    global _ua_idx
    try:
        parsed = urllib.parse.urlparse(url)
        url = urllib.parse.urlunparse(parsed._replace(
            path=urllib.parse.quote(parsed.path, safe="/:@!$&'()*+,;="),
            query=urllib.parse.quote(parsed.query, safe="=&+%")
        ))
    except Exception:
        pass

    for attempt in range(retries):
        ua = USER_AGENTS[(_ua_idx + attempt) % len(USER_AGENTS)]
        headers = {
            "User-Agent": ua,
            "Accept": "application/pdf,*/*;q=0.9" if accept_pdf else "text/html,application/pdf,*/*;q=0.8",
            "Accept-Language": "en-IN,en;q=0.9",
            "Accept-Encoding": "gzip, deflate",
            "Connection": "keep-alive",
        }
        if referer:
            headers["Referer"] = referer
        try:
            req = urllib.request.Request(url, headers=headers, method="GET")
            with urllib.request.urlopen(req, timeout=60) as r:
                data = r.read()
                _ua_idx = (_ua_idx + 1) % len(USER_AGENTS)
                return data
        except Exception as e:
            if attempt < retries - 1:
                wait = 2 * (attempt + 1)
                log.debug("  fetch attempt %d failed (%s) — retrying in %ds", attempt+1, str(e)[:60], wait)
                time.sleep(wait)
            else:
                log.warning("  fetch failed after %d attempts: %s", retries, str(e)[:80])
    return None


def _find_pdf_urls(html_bytes: bytes, page_url: str) -> list[str]:
    """Find all PDF candidate URLs in an HTML page — sorted by likelihood."""
    found = []
    priority = []  # .pdf extension = highest priority
    try:
        from bs4 import BeautifulSoup
        text = html_bytes.decode("utf-8", errors="replace")
        soup = BeautifulSoup(text, "html.parser")
        base_domain = urllib.parse.urlparse(page_url).scheme + "://" + urllib.parse.urlparse(page_url).netloc

        # Strategy 1: <a href> links
        for a in soup.find_all("a", href=True):
            h = a["href"].strip()
            if not h or h.startswith("javascript") or h == "#":
                continue
            full = h if h.startswith("http") else (base_domain + h if h.startswith("/") else urllib.parse.urljoin(page_url, h))
            hl = h.lower()
            if hl.endswith(".pdf"):
                if full not in priority:
                    priority.append(full)
            elif any(k in hl for k in ["/documents/", "/uploads/", "/files/", "download", "attachment"]):
                if full not in found:
                    found.append(full)

        # Strategy 2: iframe src
        for tag in soup.find_all(["iframe","embed","object"], src=True):
            src = tag.get("src","").strip() or tag.get("data","").strip()
            if src and (".pdf" in src.lower() or "/documents/" in src.lower()):
                full = src if src.startswith("http") else urllib.parse.urljoin(page_url, src)
                if full not in priority:
                    priority.append(full)

        # Strategy 3: Regex scan of raw HTML for quoted PDF URLs
        for m in re.finditer(r'["\']([^"\']*?\.pdf)["\']', text, re.IGNORECASE):
            u = m.group(1)
            full = u if u.startswith("http") else urllib.parse.urljoin(page_url, u)
            if full not in priority and "http" in full:
                priority.append(full)

        # Strategy 4: IRDAI-specific — /documents/{folderID}/{uuid}/filename.pdf
        for m in re.finditer(r'/documents/\d+/[a-f0-9\-]+/[^"\'>\s]+\.pdf', text, re.IGNORECASE):
            full = "https://irdai.gov.in" + m.group(0)
            if full not in priority:
                priority.append(full)

    except Exception as e:
        log.debug("  _find_pdf_urls error: %s", e)

    return priority + [u for u in found if u not in priority]


def _extract_text_from_bytes(pdf_bytes: bytes) -> str:
    """Extract text from PDF bytes in-memory."""
    import io as _io
    try:
        from pdfminer.high_level import extract_text_to_fp
        from pdfminer.layout import LAParams
        buf = StringIO()
        extract_text_to_fp(_io.BytesIO(pdf_bytes), buf,
                          laparams=LAParams(), output_type="text", codec=None)
        return buf.getvalue().strip()
    except Exception as e:
        log.debug("  pdfminer failed on bytes: %s", e)
        return ""


def _extract_full_text(path: str) -> str:
    """Extract ALL text from a PDF on disk."""
    try:
        from pdfminer.high_level import extract_text_to_fp
        from pdfminer.layout import LAParams
        buf = StringIO()
        with open(path, "rb") as f:
            extract_text_to_fp(f, buf, laparams=LAParams(), output_type="text", codec=None)
        text = buf.getvalue().strip()
        log.info("  Disk extraction: %d chars (~%d pages)", len(text), max(1, len(text)//3000))
        return text
    except Exception as e:
        log.warning("  Disk extract failed: %s", e)
        return ""


def _save_pdf(pdf_bytes: bytes, doc: dict, url: str) -> str:
    """Save PDF bytes to disk and update DB. Returns path."""
    os.makedirs(PDF_DIR, exist_ok=True)
    safe = re.sub(r"[^\w\-]", "_", (doc.get("title") or "doc")[:50])
    dest = os.path.join(PDF_DIR, f"{doc.get('source','X')}_{doc.get('id','0')}_{safe}.pdf")
    try:
        with open(dest, "wb") as f:
            f.write(pdf_bytes)
        conn = get_conn()
        conn.execute("UPDATE documents SET pdf_path=? WHERE id=?", (dest, doc["id"]))
        conn.commit(); conn.close()
        log.info("  Saved PDF → %s (%d KB)", os.path.basename(dest), len(pdf_bytes)//1024)
        return dest
    except Exception as e:
        log.warning("  Could not save PDF: %s", e)
        return ""


def get_pdf_text(doc: dict) -> str:
    """
    Get full document text using every available strategy.
    Returns as much text as possible — the more, the better the AI analysis.
    """
    os.makedirs(PDF_DIR, exist_ok=True)

    # ── 1. Already saved on disk ────────────────────────────────────
    if doc.get("pdf_path") and os.path.exists(doc["pdf_path"]):
        text = _extract_full_text(doc["pdf_path"])
        if len(text.strip()) > 100:
            log.info("  Using cached PDF: %d chars", len(text))
            return text
        elif len(text.strip()) > 0:
            log.info("  Cached PDF has only %d chars — likely scanned", len(text))
            return text  # return anyway, better than nothing
        # File exists but empty text — fall through to re-download

    url = (doc.get("url") or "").strip()
    if not url:
        log.warning("  Doc %d has no URL — metadata-only analysis", doc.get("id",0))
        return ""

    # Determine source context for better headers
    is_irdai = "irdai.gov.in" in url
    is_sebi  = "sebi.gov.in" in url
    is_dfs   = "financialservices.gov.in" in url
    referer  = ("https://irdai.gov.in/" if is_irdai else
                "https://www.sebi.gov.in/" if is_sebi else
                "https://financialservices.gov.in/")

    log.info("  Fetching URL: %s", url[:120])
    data = _fetch_bytes(url, referer=referer)

    if not data:
        log.warning("  URL fetch failed completely — metadata-only analysis")
        return ""

    log.info("  Got %d bytes — checking if PDF…", len(data))

    pdf_bytes = None
    final_url = url

    # ── 2. Direct PDF response ──────────────────────────────────────
    if data[:4] == b"%PDF":
        log.info("  ✓ Direct PDF (%d KB)", len(data)//1024)
        pdf_bytes = data

    # ── 3. HTML page — hunt for PDF links ──────────────────────────
    else:
        log.info("  HTML response — scanning for PDF links…")
        candidates = _find_pdf_urls(data, url)
        log.info("  Found %d PDF candidate(s): %s",
                 len(candidates), [c[:60] for c in candidates[:3]])

        for i, pdf_url in enumerate(candidates[:8]):
            log.info("  Trying candidate %d/%d: %s", i+1, min(len(candidates),8), pdf_url[:100])
            d = _fetch_bytes(pdf_url, referer=url, accept_pdf=True)
            if d and d[:4] == b"%PDF":
                log.info("  ✓ Got PDF from candidate %d (%d KB)", i+1, len(d)//1024)
                pdf_bytes = d
                final_url = pdf_url
                break
            elif d:
                log.debug("  Candidate %d not a PDF (first bytes: %s)", i+1, d[:16])
            time.sleep(0.5)  # be polite between attempts

        # ── 4. IRDAI-specific fallbacks ─────────────────────────────
        if not pdf_bytes and is_irdai:
            irdai_fallbacks = []

            # Try extracting document ID from URL query params
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
            for param in ["articleId", "id", "docId", "documentId"]:
                if param in qs:
                    aid = qs[param][0]
                    irdai_fallbacks.append(f"https://irdai.gov.in/documents/37343/{aid}/")
                    irdai_fallbacks.append(f"https://irdai.gov.in/documents/{aid}/")

            # Try URL path segments
            path_parts = urllib.parse.urlparse(url).path.split("/")
            for part in path_parts:
                if part.isdigit() and len(part) >= 4:
                    irdai_fallbacks.append(f"https://irdai.gov.in/documents/37343/{part}/")

            for fb_url in irdai_fallbacks[:4]:
                log.info("  IRDAI fallback: %s", fb_url)
                d = _fetch_bytes(fb_url, referer="https://irdai.gov.in/")
                if d and d[:4] == b"%PDF":
                    log.info("  ✓ Got PDF via IRDAI fallback")
                    pdf_bytes = d
                    final_url = fb_url
                    break
                elif d and d[:4] != b"%PDF" and len(d) > 500:
                    # Might be an HTML listing page — scan it too
                    more = _find_pdf_urls(d, fb_url)
                    for mu in more[:3]:
                        d2 = _fetch_bytes(mu, referer=fb_url, accept_pdf=True)
                        if d2 and d2[:4] == b"%PDF":
                            log.info("  ✓ Got PDF via IRDAI nested fallback")
                            pdf_bytes = d2
                            final_url = mu
                            break
                    if pdf_bytes:
                        break

        # ── 5. HTML body text as last resort ────────────────────────
        if not pdf_bytes:
            try:
                from bs4 import BeautifulSoup
                soup = BeautifulSoup(data.decode("utf-8", errors="replace"), "html.parser")
                for tag in soup.find_all(["nav","header","footer","script","style","aside"]):
                    tag.decompose()
                # Try to get main content area
                main = soup.find(["main","article","#content",".content"]) or soup.find("body")
                body_text = (main or soup).get_text(" ", strip=True)
                # Clean up excessive whitespace
                body_text = re.sub(r'\s{3,}', ' ', body_text).strip()
                if len(body_text) > 300:
                    log.info("  Using HTML body text (%d chars)", len(body_text))
                    return body_text[:60000]
            except Exception as e:
                log.debug("  HTML body extraction failed: %s", e)
            log.warning("  All PDF strategies failed — metadata-only analysis")
            return ""

    # ── Extract text from PDF ────────────────────────────────────────
    text = _extract_text_from_bytes(pdf_bytes)

    if text and len(text.strip()) > 100:
        log.info("  ✓ Extracted %d chars from PDF in memory", len(text))
    else:
        log.info("  In-memory extraction: %d chars — PDF may be scanned/image-based", len(text))

    # ── Save PDF to disk for future use ─────────────────────────────
    dest = _save_pdf(pdf_bytes, doc, final_url)

    # If in-memory failed, try again from disk (sometimes helps)
    if not text and dest:
        log.info("  Retrying text extraction from disk…")
        text = _extract_full_text(dest)

    return text


# ── Chunking ────────────────────────────────────────────────────────
def chunk_text(text: str) -> list[str]:
    """
    Split text into overlapping chunks of ~CHUNK_SIZE chars.
    Tries to split at sentence/paragraph boundaries.
    """
    if len(text) <= CHUNK_SIZE:
        return [text]

    chunks = []
    start  = 0
    while start < len(text):
        end = min(start + CHUNK_SIZE, len(text))
        # Try to end at a paragraph or sentence boundary
        if end < len(text):
            for boundary in ["\n\n", ".\n", ". ", "\n"]:
                pos = text.rfind(boundary, start + CHUNK_SIZE//2, end)
                if pos > start:
                    end = pos + len(boundary)
                    break
        chunks.append(text[start:end])
        start = end - CHUNK_OVERLAP
        if start >= len(text):
            break

    # Cap to MAX_CHUNKS — if too many, keep first, last, and evenly spaced middles
    if len(chunks) > MAX_CHUNKS:
        step     = len(chunks) // MAX_CHUNKS
        kept     = [chunks[i] for i in range(0, len(chunks), step)][:MAX_CHUNKS-2]
        chunks   = [chunks[0]] + kept + [chunks[-1]]
        log.info("  Large doc: capped to %d chunks from %d total", len(chunks), len(chunks))

    return chunks


def summarise_chunks(chunks: list[str], doc_title: str) -> str:
    """
    For multi-chunk docs: summarise each chunk individually,
    then combine into a master summary for final analysis.
    """
    if len(chunks) == 1:
        return chunks[0][:SUMMARY_MAX]

    log.info("  Summarising %d chunks…", len(chunks))
    chunk_summaries = []

    for i, chunk in enumerate(chunks):
        prompt = f"""Summarise this excerpt (part {i+1} of {len(chunks)}) from the regulatory document "{doc_title}".
Focus on: regulatory requirements, compliance obligations, deadlines, and any department-specific impacts.
Be concise — 3-5 sentences maximum.

EXCERPT:
{chunk[:3500]}"""

        reply = _ollama_call([{"role": "user", "content": prompt}],
                             max_tokens=400, temperature=0.2)
        if reply and "not reachable" not in reply.lower():
            chunk_summaries.append(f"[Part {i+1}]: {reply.strip()}")
        else:
            # Fallback: use first 500 chars of chunk
            chunk_summaries.append(f"[Part {i+1}]: {chunk[:500]}")

        time.sleep(1.5)  # wait after chunk call — lets model unload from RAM

    combined = "\n\n".join(chunk_summaries)
    log.info("  Combined summary: %d chars", len(combined))
    return combined[:SUMMARY_MAX]


# ── Ollama calls ────────────────────────────────────────────────────
def _ollama_call(messages: list, max_tokens=1024, temperature=0.3) -> str:
    payload = json.dumps({
        "model":      OLLAMA_MODEL,
        "messages":   messages,
        "stream":     False,
        "keep_alive": 0,        # ← KEY: unload model from RAM immediately after each call
        "options":  {
            "temperature":  temperature,
            "num_predict":  max_tokens,
            "num_ctx":      2048,  # smaller context = much less RAM used
            "num_thread":   4,     # cap CPU threads
        }
    }).encode("utf-8")
    try:
        req = urllib.request.Request(
            OLLAMA_URL, data=payload,
            headers={"Content-Type": "application/json"}, method="POST"
        )
        with urllib.request.urlopen(req, timeout=240) as r:
            return json.loads(r.read()).get("message", {}).get("content", "")
    except Exception as e:
        log.error("Ollama call failed: %s", e)
        return ""


def analyse_document(doc_text: str, doc_title: str, source: str, category: str) -> dict:
    """
    Core AI analysis. Returns dict with:
      - impact_level: High / Medium / Low
      - impact_reason: one sentence why
      - dept_tags: ["Compliance", "HR", ...]
      - dept_impact: {"Compliance": "...", "HR": "..."}
    """
    system = f"""You are a regulatory compliance expert for an insurance organization.
Your job is to analyse regulatory documents and determine their impact on internal departments.

The organization's departments are: {DEPT_STR}

Always respond in valid JSON only. No explanation outside the JSON."""

    # Build subfunctions reference string
    subfunc_ref = "; ".join([f"{d}: [{', '.join(DEPT_SUBFUNCTIONS[d])}]" for d in DEPARTMENTS])

    prompt = f"""Analyse this regulatory document and return a JSON object.

DOCUMENT TITLE: {doc_title}
SOURCE: {source}
CATEGORY: {category}

DOCUMENT CONTENT:
{doc_text}

Department sub-functions reference:
{subfunc_ref}

Return this exact JSON structure (nothing else — no markdown, no explanation):
{{
  "impact_level": "High" | "Medium" | "Low",
  "impact_reason": "One sentence explaining why this level was assigned for the organization",
  "dept_tags": ["Department1", "Department2"],
  "dept_subfuncs": {{
    "Department1": ["SubFunction1", "SubFunction2"],
    "Department2": ["SubFunction1"]
  }},
  "dept_impact": {{
    "Department1": "2-3 sentences: what specifically this department needs to do or how they are affected. Mention deadlines, actions, or provisions if stated.",
    "Department2": "..."
  }}
}}

Rules:
- Only include departments that are ACTUALLY affected
- dept_tags must be a subset of: {DEPT_STR}
- dept_subfuncs values must only use sub-functions from the reference list above
- impact_level High = direct mandatory action required for the organization
- impact_level Medium = indirect impact or operational changes needed
- impact_level Low = awareness only, no direct action required
- dept_impact and dept_subfuncs should only contain departments in dept_tags"""

    response = _ollama_call(
        [{"role": "system", "content": system},
         {"role": "user", "content": prompt}],
        max_tokens=2048, temperature=0.2
    )

    return _parse_analysis_response(response, doc_title)


def _parse_analysis_response(response: str, doc_title: str) -> dict:
    """Parse AI JSON response robustly — handles markdown fences, partial JSON, etc."""
    default = {
        "impact_level":  "Low",
        "impact_reason": "Could not parse AI analysis",
        "dept_tags":     [],
        "dept_impact":   {},
    }

    if not response:
        return default

    # Strip markdown code fences
    text = response.strip()
    text = re.sub(r"^```(?:json)?\s*", "", text, flags=re.MULTILINE)
    text = re.sub(r"```\s*$", "", text, flags=re.MULTILINE)
    text = text.strip()

    # Find JSON object
    m = re.search(r"\{.*\}", text, re.DOTALL)
    if not m:
        log.warning("  No JSON found in response for: %s", doc_title[:50])
        return default

    try:
        data = json.loads(m.group(0))
    except json.JSONDecodeError as e:
        # Try to fix common issues: trailing commas
        fixed = re.sub(r",\s*([}\]])", r"\1", m.group(0))
        try:
            data = json.loads(fixed)
        except Exception:
            log.warning("  JSON parse failed for %s: %s", doc_title[:50], e)
            return default

    # Validate and clean
    result = {}
    level = str(data.get("impact_level", "Low")).strip()
    result["impact_level"]  = level if level in ("High","Medium","Low") else "Low"
    result["impact_reason"] = str(data.get("impact_reason", ""))[:500]

    # Validate dept_tags against known list
    raw_tags = data.get("dept_tags", [])
    if isinstance(raw_tags, list):
        result["dept_tags"] = [d for d in raw_tags if d in DEPARTMENTS]
    else:
        result["dept_tags"] = []

    # Validate dept_impact
    raw_impact = data.get("dept_impact", {})
    if isinstance(raw_impact, dict):
        result["dept_impact"] = {
            k: str(v)[:800]
            for k, v in raw_impact.items()
            if k in DEPARTMENTS
        }
    else:
        result["dept_impact"] = {}

    return result


# ── Main analysis pipeline ──────────────────────────────────────────
def analyse_doc(doc_id: int, rerun: bool = False) -> bool:
    """
    Full pipeline for one document.
    Returns True on success, False on skip/failure.
    """
    conn = get_conn()
    row = conn.execute("SELECT * FROM documents WHERE id=?", (doc_id,)).fetchone()
    conn.close()

    if not row:
        log.warning("Doc %d not found", doc_id)
        return False

    doc = dict(row)

    # Skip if already analysed (unless rerun)
    if not rerun and doc.get("analysed_at") and doc.get("dept_tags") and doc["dept_tags"] != "[]":
        log.info("  Doc %d already analysed — skipping (use --rerun to redo)", doc_id)
        return False

    log.info("─── Analysing [%d] %s", doc_id, doc["title"][:70])

    # Step 1: Get PDF text
    log.info("  Step 1/4: Fetching PDF text…")
    full_text = get_pdf_text(doc)

    if not full_text or len(full_text.strip()) < 80:
        log.warning("  No usable text (%d chars) — enriching with metadata", len(full_text.strip()) if full_text else 0)
        conn2 = get_conn()
        similar = conn2.execute(
            "SELECT title FROM documents WHERE source=? AND category=? AND id!=? AND title!='' LIMIT 3",
            (doc.get("source",""), doc.get("category",""), doc.get("id",0))
        ).fetchall()
        conn2.close()
        similar_str = "; ".join(r[0][:80] for r in similar) if similar else ""
        full_text = "\n".join(filter(None, [
            f"DOCUMENT TITLE: {doc.get('title','')}",
            f"SOURCE: {doc.get('source','')} — {doc.get('section','')}",
            f"CATEGORY: {doc.get('category','')}",
            f"PUBLISHED: {doc.get('pub_date','Unknown')}",
            f"KEYWORD-BASED IMPACT: {doc.get('impact_level','')} — {doc.get('impact_reason','')}",
            f"DOCUMENT URL: {doc.get('url','')}",
            f"SIMILAR DOCS IN SAME SECTION: {similar_str}" if similar_str else "",
            "NOTE: PDF text could not be extracted. Base analysis on document title, source, category, and regulatory context.",
        ]))

    # Step 2: Chunk if large
    log.info("  Step 2/4: Chunking (%d chars)…", len(full_text))
    chunks = chunk_text(full_text)
    log.info("  → %d chunk(s)", len(chunks))

    # Step 3: Summarise chunks (if multiple)
    log.info("  Step 3/4: Building document summary…")
    doc_summary = summarise_chunks(chunks, doc["title"])

    # Step 4: AI analysis
    log.info("  Step 4/4: Running AI analysis…")
    result = analyse_document(
        doc_text  = doc_summary,
        doc_title = doc["title"],
        source    = doc["source"],
        category  = doc["category"],
    )

    # Save to DB
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    conn = get_conn()
    conn.execute("""
        UPDATE documents SET
            ai_impact_level  = ?,
            ai_impact_reason = ?,
            dept_tags        = ?,
            dept_impact      = ?,
            analysed_at      = ?,
            analysis_version = COALESCE(analysis_version, 0) + 1
        WHERE id = ?
    """, (
        result["impact_level"],
        result["impact_reason"],
        json.dumps(result["dept_tags"]),
        json.dumps(result["dept_impact"]),
        now,
        doc_id,
    ))
    conn.commit(); conn.close()

    log.info("  ✓ Impact: %-6s  Depts: %s",
             result["impact_level"],
             ", ".join(result["dept_tags"]) or "none")
    return True


def run_batch(limit: int = 40, rerun: bool = False, doc_ids: list = None) -> int:
    """
    Run analysis on a batch of documents.
    - doc_ids: specific IDs to process
    - limit: how many to process (0 = all)
    - rerun: re-analyse already-analysed docs
    """
    ensure_columns()
    conn = get_conn()

    if doc_ids:
        placeholders = ",".join("?" * len(doc_ids))
        rows = conn.execute(
            f"SELECT id FROM documents WHERE id IN ({placeholders}) ORDER BY id DESC",
            doc_ids
        ).fetchall()
    elif rerun:
        q = "SELECT id FROM documents ORDER BY pub_date DESC, id DESC"
        q += f" LIMIT {limit}" if limit > 0 else ""
        rows = conn.execute(q).fetchall()
    else:
        # Only unanalysed docs — pub_date DESC so newest first
        q = """SELECT id FROM documents
               WHERE analysed_at IS NULL OR dept_tags IS NULL OR dept_tags = '[]'
               ORDER BY pub_date DESC, id DESC"""
        q += f" LIMIT {limit}" if limit > 0 else ""
        rows = conn.execute(q).fetchall()

    conn.close()
    ids = [r[0] for r in rows]

    if not ids:
        log.info("No documents to analyse.")
        return 0

    log.info("══ Starting analysis: %d document(s) ══", len(ids))
    success = 0
    for i, doc_id in enumerate(ids, 1):
        log.info("[%d/%d]", i, len(ids))
        try:
            if analyse_doc(doc_id, rerun=rerun):
                success += 1
        except MemoryError:
            log.error("  MemoryError on doc %d — Ollama ran out of RAM.", doc_id)
            log.error("  Wait 30s for RAM to free, then try again with fewer docs.")
            time.sleep(30)
        except Exception as e:
            log.error("  Failed doc %d: %s", doc_id, e)

        # Large pause between docs — keeps RAM free on low-memory machines
        # Change to 15 if you still get crashes, lower to 3 on a powerful machine
        if i < len(ids):
            log.info("  Cooling down 10s before next doc…")
            time.sleep(10)

    log.info("══ Analysis complete: %d/%d succeeded ══", success, len(ids))
    return success


def run_for_new_docs(doc_ids: list) -> None:
    """
    Called automatically by server.py after a scrape.
    Analyses only newly added documents.
    Background thread safe.
    """
    if not doc_ids:
        return
    log.info("[auto-analyse] Queued %d new docs for analysis", len(doc_ids))
    ensure_columns()
    for doc_id in doc_ids:
        try:
            analyse_doc(doc_id, rerun=False)
            time.sleep(0.5)
        except Exception as e:
            log.error("[auto-analyse] Doc %d failed: %s", doc_id, e)


# ── CLI ─────────────────────────────────────────────────────────────
if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(
        description="Policy Insights — Department Impact Analyser"
    )
    parser.add_argument("--all",    action="store_true", help="Analyse ALL unanalysed docs (no limit)")
    parser.add_argument("--rerun",  action="store_true", help="Re-analyse even already-analysed docs")
    parser.add_argument("--id",     type=int,            help="Analyse one specific doc by ID")
    parser.add_argument("--limit", type=int, default=5,
        help="How many docs to process (default: 5). Use --limit 1 on low-RAM machines.")
    args = parser.parse_args()

    if not os.path.exists(DB_PATH):
        print(f"ERROR: Database not found at {DB_PATH}")
        print("Run scraper.py first.")
        sys.exit(1)

    # Warn if RAM looks low
    try:
        import psutil
        ram_gb = psutil.virtual_memory().available / (1024**3)
        if ram_gb < 8:
            print(f"⚠  WARNING: Only {ram_gb:.1f}GB RAM available.")
            print("   The AI model needs ~8GB+ free. Crashes likely.")
            print("   Try: python analyse.py --limit 1")
            print()
        else:
            print(f"✓  RAM available: {ram_gb:.1f}GB")
    except ImportError:
        pass  # psutil not installed — skip check

    print("Starting analysis. If your computer slows down, press Ctrl+C to stop.")
    print(f"Processing {args.limit if not args.all else 'all'} document(s).")
    print()

    ensure_columns()

    if args.id:
        print(f"Analysing doc ID {args.id}…")
        analyse_doc(args.id, rerun=args.rerun)
    elif args.all:
        run_batch(limit=0, rerun=args.rerun)
    else:
        run_batch(limit=args.limit, rerun=args.rerun)
