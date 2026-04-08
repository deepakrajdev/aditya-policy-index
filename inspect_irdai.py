"""
Run this to inspect IRDAI HTML and find the real pagination mechanism.
    python inspect_irdai.py
"""
import re, urllib.request
from bs4 import BeautifulSoup

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/122.0.0.0 Safari/537.36",
    "Accept": "text/html,*/*",
    "Accept-Language": "en-IN,en;q=0.9",
}

def fetch(url):
    req = urllib.request.Request(url, headers=HEADERS)
    with urllib.request.urlopen(req, timeout=20) as r:
        return r.read().decode("utf-8", errors="replace")

url = "https://irdai.gov.in/notifications"
print(f"Fetching {url} ...")
html = fetch(url)
soup = BeautifulSoup(html, "html.parser")

# 1. Find all pagination-related links
print("\n=== PAGINATION LINKS (hrefs with cur= or delta= or page=) ===")
for a in soup.find_all("a", href=True):
    h = a["href"]
    if any(k in h for k in ["cur=","delta=","page=","start=","index="]):
        print(f"  TEXT: {a.get_text()[:40]!r:45} HREF: {h[:120]}")

# 2. Find portlet namespaces
print("\n=== PORTLET NAMESPACES ===")
for tag in soup.find_all(True, {"data-portlet-namespace": True}):
    print(f"  tag={tag.name}  ns={tag['data-portlet-namespace'][:80]}")

# 3. Find forms
print("\n=== FORMS ===")
for form in soup.find_all("form"):
    print(f"  action={form.get('action','')[:100]}  id={form.get('id','')}")
    for inp in form.find_all("input"):
        print(f"    input name={inp.get('name','')}  value={inp.get('value','')[:40]}")

# 4. Find JavaScript with pagination hints
print("\n=== JS PAGINATION HINTS ===")
for script in soup.find_all("script"):
    t = script.string or ""
    for pattern in [r"portletNamespace['\"]?\s*[:=]\s*['\"]([^'\"]+)",
                    r"_INSTANCE_([A-Za-z0-9]+)",
                    r"delta['\"]?\s*[:=]\s*(\d+)",
                    r"cur['\"]?\s*[:=]\s*(\d+)",
                    r"(navigate|paginate|loadPage)\s*\(",
                    r"currIndex|currentPage|pageNo"]:
        m = re.search(pattern, t)
        if m:
            # Print surrounding context
            start = max(0, m.start()-60)
            end   = min(len(t), m.end()+60)
            print(f"  PATTERN {pattern[:30]!r}: ...{t[start:end].strip()}...")
            break

# 5. Count table rows to see how many docs are on page 1
print("\n=== TABLE ROWS ===")
for table in soup.find_all("table"):
    rows = table.find_all("tr")
    tds  = [r for r in rows if r.find("td")]
    print(f"  table rows={len(rows)}  data_rows={len(tds)}")
    if tds:
        print(f"  First data row cells: {[c.get_text()[:30] for c in tds[0].find_all('td')]}")
        if len(tds) > 1:
            print(f"  Last  data row cells: {[c.get_text()[:30] for c in tds[-1].find_all('td')]}")

# 6. Look for "next page" or pagination controls
print("\n=== PAGINATION CONTROLS ===")
for el in soup.find_all(class_=re.compile(r"pag|next|prev|page", re.I)):
    txt = el.get_text()[:80].strip()
    cls = el.get("class", [])
    if txt or cls:
        print(f"  class={cls}  text={txt!r}")

print("\n=== RAW HTML SNIPPET (pagination area) ===")
# Find the section of HTML near "cur=" or "delta="
idx = html.find("delta=")
if idx == -1:
    idx = html.find("cur=")
if idx > 0:
    print(html[max(0,idx-200):idx+300])
else:
    print("  No delta= or cur= found in HTML at all!")
    # Show last 1000 chars which often has pagination
    print("\n  Last 500 chars of body:")
    print(html[-500:])