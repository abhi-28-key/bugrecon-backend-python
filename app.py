import sys
if sys.platform.startswith("win"):
    import asyncio
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import requests
from typing import List, Set
import json
import socket
import whois
import aiohttp
import asyncio
import ssl
import uuid
import time
from bs4 import BeautifulSoup
import os
import random
import traceback
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
from bs4 import XMLParsedAsHTMLWarning
import warnings
warnings.filterwarnings("ignore", category=XMLParsedAsHTMLWarning)

# --- API KEYS (for demo, move to env vars for production) ---
WHOISXML_API_KEY = "at_UEHm1sAVK6oEonVWUQKWYBUNWWGnV"
VIRUSTOTAL_API_KEY = "a258afb328410104bf8afefef2803f7d5a8018e098be237e48c098b2fd6140eb"
SECURITYTRAILS_API_KEY = "iAYdgZ1eorHPvzRbfZ2FjKsAEIzBI3hp"

app = FastAPI()

# Enable CORS for all origins (for development)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class DomainRequest(BaseModel):
    domain: str

def dedupe(items: List[str]) -> List[str]:
    seen: Set[str] = set()
    out = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out

@app.post("/api/subfinder")
def subfinder_scan(req: DomainRequest):
    domain = req.domain.strip()
    print(f"[LOG] /api/subfinder called with domain: {domain}")
    subdomains = []
    errors = []
    # WhoisXML
    try:
        resp = requests.get(
            f"https://subdomains.whoisxmlapi.com/api/v1?apiKey={WHOISXML_API_KEY}&domainName={domain}",
            timeout=20
        )
        data = resp.json()
        if "subdomains" in data:
            subdomains += [f"{s}.{domain}" for s in data["subdomains"]]
    except Exception as e:
        errors.append(f"WhoisXML: {e}")
    # VirusTotal
    try:
        headers = {"x-apikey": VIRUSTOTAL_API_KEY}
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/domains/{domain}/subdomains?limit=40",
            headers=headers, timeout=20
        )
        data = resp.json()
        if "data" in data:
            subdomains += [d["id"] for d in data["data"] if "id" in d]
    except Exception as e:
        errors.append(f"VirusTotal: {e}")
    # SecurityTrails
    try:
        headers = {"APIKEY": SECURITYTRAILS_API_KEY}
        resp = requests.get(
            f"https://api.securitytrails.com/v1/domain/{domain}/subdomains",
            headers=headers, timeout=20
        )
        data = resp.json()
        if "subdomains" in data:
            subdomains += [f"{s}.{domain}" for s in data["subdomains"]]
    except Exception as e:
        errors.append(f"SecurityTrails: {e}")
    subdomains = dedupe(subdomains)
    if not subdomains and errors:
        raise HTTPException(status_code=500, detail="; ".join(errors))
    return {"results": dedupe(subdomains), "count": len(set(subdomains)), "errors": errors}

@app.post("/api/gau")
def gau_scan(req: DomainRequest):
    domain = req.domain.strip()
    print(f"[LOG] /api/gau called with domain: {domain}")
    urls = []
    errors = []
    # VirusTotal URLs
    try:
        headers = {"x-apikey": VIRUSTOTAL_API_KEY}
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/domains/{domain}/urls?limit=40",
            headers=headers, timeout=20
        )
        data = resp.json()
        if "data" in data:
            for d in data["data"]:
                if "attributes" in d and "url" in d["attributes"]:
                    urls.append(d["attributes"]["url"])
    except Exception as e:
        errors.append(f"VirusTotal: {e}")
    # SecurityTrails historical data
    try:
        headers = {"APIKEY": SECURITYTRAILS_API_KEY}
        resp = requests.get(
            f"https://api.securitytrails.com/v1/history/{domain}/dns/a",
            headers=headers, timeout=20
        )
        data = resp.json()
        if "records" in data:
            for rec in data["records"]:
                if "values" in rec:
                    for v in rec["values"]:
                        if "ip" in v:
                            urls.append(f"http://{domain} ({v['ip']})")
    except Exception as e:
        errors.append(f"SecurityTrails: {e}")
    # Wayback Machine URLs
    try:
        resp = requests.get(
            f"http://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=json&fl=original&collapse=urlkey",
            timeout=20
        )
        data = resp.json()
        if isinstance(data, list) and len(data) > 1:
            urls += [row[0] for row in data[1:] if row and isinstance(row, list)]
    except Exception as e:
        errors.append(f"Wayback: {e}")
    # Common Crawl URLs
    try:
        cc_index_url = f"http://index.commoncrawl.org/collinfo.json"
        cc_indexes = requests.get(cc_index_url, timeout=10).json()
        for idx in cc_indexes[:2]:  # Only check the latest 2 indexes for speed
            api_url = idx.get('cdx-api')
            if not api_url:
                continue
            resp = requests.get(f"{api_url}?url=*.{domain}/*&output=json", timeout=20)
            for line in resp.iter_lines():
                if line:
                    try:
                        obj = json.loads(line)
                        if 'url' in obj:
                            urls.append(obj['url'])
                    except Exception:
                        continue
    except Exception as e:
        errors.append(f"CommonCrawl: {e}")
    urls = dedupe(urls)
    if not urls and errors:
        raise HTTPException(status_code=500, detail="; ".join(errors))
    return {"urls": dedupe(urls), "count": len(set(urls)), "errors": errors}

@app.post("/api/whois")
def whois_lookup(req: DomainRequest):
    domain = req.domain.strip()
    # Try python-whois first
    try:
        w = whois.whois(domain)
        def date_to_str(val):
            if isinstance(val, list):
                return str(val[0]) if val else None
            return str(val) if val else None
        def to_list(val):
            if val is None:
                return []
            if isinstance(val, list):
                return [str(x) for x in val if x]
            return [str(val)]
        try:
            ip = socket.gethostbyname(domain)
        except Exception:
            ip = None
        result = {
            "domain": domain,
            "registrar": w.registrar,
            "creation_date": date_to_str(w.creation_date),
            "expiration_date": date_to_str(w.expiration_date),
            "updated_date": date_to_str(w.updated_date),
            "name_servers": to_list(w.name_servers),
            "status": to_list(w.status),
            "emails": to_list(getattr(w, 'emails', None)),
            "dnssec": getattr(w, 'dnssec', None),
            "ip_address": ip,
        }
        # If registrar or creation_date is missing, treat as failure and try fallback
        if not result["registrar"] and not result["creation_date"]:
            raise Exception("python-whois incomplete")
        return {"result": result}
    except Exception:
        # Fallback: use free public WHOIS API (api-ninjas.com)
        try:
            api_key = "yToP7kQxlBYSqwP1GdWEsQ==FzN8jTnDPPBe0vSs"  # Replace with your free API key from api-ninjas.com
            headers = {"X-Api-Key": api_key}
            resp = requests.get(f"https://api.api-ninjas.com/v1/whois?domain={domain}", headers=headers, timeout=15)
            if resp.status_code != 200:
                raise Exception(f"API-Ninjas error: {resp.text}")
            data = resp.json()
            result = {
                "domain": data.get("domain_name", domain),
                "registrar": data.get("registrar"),
                "creation_date": data.get("creation_date"),
                "expiration_date": data.get("expiration_date"),
                "updated_date": data.get("updated_date"),
                "name_servers": data.get("name_servers", []),
                "status": data.get("status", []),
                "emails": data.get("emails", []),
                "dnssec": data.get("dnssec"),
                "ip_address": data.get("ip_address"),
            }
            return {"result": result}
        except Exception as e2:
            raise HTTPException(status_code=500, detail=f"WHOIS lookup failed for this TLD. Try a different domain or TLD. (Error: {e2})")

# --- PYHTTPX TOOLKIT HELPERS ---
HISTORY_FILE = 'pyhttpx_scan_history.jsonl'

def save_scan_history(entry):
    with open(HISTORY_FILE, 'a') as f:
        f.write(json.dumps(entry) + '\n')

def load_scan_history():
    if not os.path.exists(HISTORY_FILE):
        return []
    with open(HISTORY_FILE, 'r') as f:
        return [json.loads(line) for line in f if isinstance(line, str) and line.strip()]

try:
    from playwright.sync_api import sync_playwright
    PLAYWRIGHT_AVAILABLE = True
except ImportError:
    PLAYWRIGHT_AVAILABLE = False

from playwright.async_api import async_playwright

async def fetch_with_session(url, session):
    user_agents = [
        # Chrome (Windows)
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/114.0.0.0 Safari/537.36",
        # Firefox (Windows)
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 Firefox/117.0",
        # Edge (Windows)
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/114.0.0.0 Safari/537.36 Edg/114.0.1823.67",
        # Chrome (Mac)
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/114.0.0.0 Safari/537.36",
        # Safari (Mac)
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.0 Safari/605.1.15",
        # Chrome (Android)
        "Mozilla/5.0 (Linux; Android 10; SM-G975F) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/114.0.0.0 Mobile Safari/537.36",
        # Safari (iPhone)
        "Mozilla/5.0 (iPhone; CPU iPhone OS 16_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.0 Mobile/15E148 Safari/604.1",
    ]
    accept_languages = [
        "en-US,en;q=0.9",
        "en-GB,en;q=0.8",
        "en-US,en;q=0.5",
        "en;q=0.8",
        "en-US,en;q=0.7,en-GB;q=0.3"
    ]
    referers = [
        "https://google.com",
        "https://bing.com",
        "https://duckduckgo.com",
        "https://yahoo.com",
        "https://www.facebook.com/",
        "https://twitter.com/"
    ]
    headers = {
        "User-Agent": random.choice(user_agents),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": random.choice(accept_languages),
        "Referer": random.choice(referers),
        "Connection": "keep-alive",
    }
    session.headers.update(headers)
    result = {'url': url}
    try:
        print(f"Fetching (requests): {url} with UA: {headers['User-Agent']}")
        resp = session.get(url, timeout=30, verify=False)
        result['status'] = resp.status_code
        result['headers'] = dict(resp.headers)
        result['cookies'] = session.cookies.get_dict()
        result['content_length'] = len(resp.content)
        from bs4 import BeautifulSoup
        soup = BeautifulSoup(resp.text, 'html.parser')
        result['title'] = soup.title.string.strip() if (soup.title and isinstance(soup.title.string, str)) else ''
        result['server'] = resp.headers.get('Server', '')
        tech = []
        if 'x-powered-by' in resp.headers:
            tech.append(resp.headers['x-powered-by'])
        if 'server' in resp.headers:
            tech.append(resp.headers['server'])
        result['tech'] = tech
        # If forbidden or service unavailable, try Playwright
        if resp.status_code in [403, 503]:
            raise Exception(f"Status {resp.status_code}, trying Playwright fallback")
    except Exception as e:
        print(f"Exception for {url}: {e} ({type(e)})")
        import traceback
        traceback.print_exc()
        # Playwright async fallback
        try:
            print(f"Trying Playwright (async) for {url}")
            async with async_playwright() as p:
                browser = await p.chromium.launch(headless=True)
                page = await browser.new_page()
                response = await page.goto(url, timeout=30000)
                content = await page.content()
                status = response.status if response else 200
                from bs4 import BeautifulSoup
                soup = BeautifulSoup(content, 'html.parser')
                result['title'] = soup.title.string.strip() if (soup.title and isinstance(soup.title.string, str)) else ''
                result['status'] = status
                result['server'] = ''
                result['headers'] = {}
                result['cookies'] = await page.context.cookies()
                result['content_length'] = len(content)
                result['tech'] = []
                await browser.close()
        except Exception as e2:
            print(f"Playwright (async) failed for {url}: {e2} ({type(e2)})")
            traceback.print_exc()
            result['error'] = f"requests: {str(e)}; playwright: {str(e2)}"
    return result

async def scan_targets_async(targets):
    import time
    import random
    import asyncio
    results = []
    session = requests.Session()
    semaphore = asyncio.Semaphore(5)  # Limit to 5 concurrent requests

    async def fetch_with_delay(url):
        async with semaphore:
            await asyncio.sleep(random.uniform(1.5, 4.5))
            return await fetch_with_session(url, session)

    tasks = [fetch_with_delay(url if url.startswith('http') else 'http://' + url) for url in targets]
    results = await asyncio.gather(*tasks)
    return results

# --- PYHTTPX TOOLKIT ENDPOINTS ---
from fastapi import UploadFile, File, Form
from fastapi.responses import JSONResponse
from typing import Optional

@app.post('/api/pyhttpx/scan')
async def pyhttpx_scan(
    targets: Optional[str] = Form(None),
    targets_file: Optional[UploadFile] = File(None)
):
    # Accept targets as text or file
    target_list = []
    if targets:
        target_list = []
        for line in targets.splitlines():
            s = str(line).strip()
            if s and (s.startswith('http') or '.' in s):
                target_list.append(s)
    elif targets_file:
        content = await targets_file.read()
        target_list = []
        for line in content.decode().splitlines():
            s = str(line).strip()
            if s and (s.startswith('http') or '.' in s):
                target_list.append(s)
    else:
        return JSONResponse({'error': 'No targets provided'}, status_code=400)

    print('Target list:', target_list)

    scan_id = str(uuid.uuid4())
    timestamp = int(time.time())
    # Use async scan logic
    results = await scan_targets_async(target_list)
    print('Scan results:', results)

    # Filter only LIVE results (status 200-399)
    live_results = [r for r in results if r.get('status') and 200 <= r['status'] < 400]

    entry = {
        'id': scan_id,
        'timestamp': timestamp,
        'targets': target_list,
        'results': live_results
    }
    save_scan_history(entry)
    return {'scan_id': scan_id, 'results': live_results}

@app.get('/api/pyhttpx/history')
def pyhttpx_history():
    history = load_scan_history()
    return list(reversed(history))

@app.post('/api/test-requests')
def test_requests(request: Request):
    data = request.query_params
    url = data.get('url')
    if not url:
        return {'error': 'No url provided'}
    try:
        resp = requests.get(url, timeout=30, headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
        })
        return {'status_code': resp.status_code, 'reason': resp.reason}
    except Exception as e:
        return {'error': str(e)}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host="0.0.0.0", port=8000) 