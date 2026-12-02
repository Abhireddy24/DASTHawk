"""
DASTHawk v3 — Scan engine.
Crawls the target, builds tasks, dispatches checks, emits SSE events.
"""

import time, re, urllib.parse, requests
from bs4 import BeautifulSoup
from typing import List, Dict
from .checks import (test_sqli, test_xss, test_ssrf, test_idor,
                     test_business_logic, test_security_headers)

RATE_DELAY = {"slow": 1.2, "medium": 0.35, "fast": 0.05}

CHECK_MAP = {
    "sqli":    test_sqli,
    "xss":     test_xss,
    "ssrf":    test_ssrf,
    "idor":    test_idor,
    "logic":   test_business_logic,
    "headers": test_security_headers,
}

# Params that are strong candidates for each vuln type
PARAM_AFFINITY = {
    "sqli":  {"id","user","username","search","q","query","filter","sort","page","category",
              "product","item","order","name","keyword","term"},
    "xss":   {"q","search","name","comment","msg","message","text","content","title","body",
              "input","query","keyword","term","s","p"},
    "ssrf":  {"url","target","dest","redirect","uri","path","resource","src","href","link",
              "callback","fetch","proxy","ref","return","next","goto","host"},
    "idor":  {"id","user_id","account","doc","order","record","file","uid","ref","pid",
              "post_id","item_id","product_id","customer","invoice"},
    "logic": {"price","amount","qty","quantity","total","cost","fee","discount","coupon",
              "role","admin","is_admin","group","privilege","voucher","promo","code"},
}


class ScanEngine:
    def __init__(self, target, checks, depth, rate, max_pages):
        self.target    = target.rstrip("/")
        self.checks    = checks
        self.depth     = depth
        self.delay     = RATE_DELAY.get(rate, 0.35)
        self.max_pages = max_pages
        self.visited   = set()
        self.req_count = 0
        self.session   = requests.Session()
        self.session.headers["User-Agent"] = "DASTHawk/3.0 Security Scanner (authorized testing)"
        self.session.verify = False
        requests.packages.urllib3.disable_warnings()

    def run(self, q):
        self._emit(q, "log", "info", f"Starting scan: {self.target}")
        self._emit(q, "log", "info", f"Checks enabled: {', '.join(self.checks)}")

        # 1. Crawl
        self._emit(q, "log", "info", "Phase 1: Crawling target for pages, forms and parameters...")
        pages = self._crawl()
        self._emit(q, "log", "info", f"Crawl complete — {len(pages)} pages, "
                   f"{sum(len(p['forms']) for p in pages)} forms discovered")

        # 2. Build tasks
        tasks = self._build_tasks(pages)
        total = len(tasks)
        self._emit(q, "log", "info", f"Phase 2: {total} test cases queued")
        self._emit(q, "progress", pct=0, label=f"0/{total} tests complete")

        # 3. Execute
        findings_seen = set()  # deduplicate by (type, url, param)
        for i, task in enumerate(tasks, 1):
            if not task:
                continue
            vtype = task["type"]
            fn    = CHECK_MAP.get(vtype)
            if not fn:
                continue

            self._emit(q, "log", "info",
                f"[{vtype.upper():7}] {task['method']:4} {task['url']} | param={task.get('param','—')}")

            try:
                result = fn(self.session, task, self.delay)
                self.req_count += 1
            except Exception as e:
                self._emit(q, "log", "warn", f"Check error on {task['url']}: {e}")
                result = None

            pct = int(i / total * 100)
            self._emit(q, "progress", pct=pct,
                       label=f"{i}/{total} — [{vtype.upper()}] {task['url']}")

            # Handle both single finding dict and list (headers returns list)
            results = result if isinstance(result, list) else ([result] if result else [])
            for r in results:
                if not r:
                    continue
                dedup_key = (r["type"], r["url"], r.get("param",""))
                if dedup_key in findings_seen:
                    continue
                findings_seen.add(dedup_key)
                self._emit(q, "finding", finding=r)
                self._emit(q, "log", "vuln",
                    f"★ CONFIRMED [{r['severity'].upper()}] {r['name']} | {r['url']} | param={r.get('param','—')}")
                self._emit(q, "log", "vuln",
                    f"  Evidence: {r.get('evidence','')[:120]}")

            if not result:
                self._emit(q, "log", "ok",
                    f"  Safe — no vulnerability detected")

            time.sleep(self.delay)

        self._emit(q, "log", "info",
            f"Scan finished — {len(findings_seen)} confirmed findings, {self.req_count} requests sent")
        self._emit(q, "done", findings=list(findings_seen), req_count=self.req_count)

    # ─── Crawler ─────────────────────────────────────────────
    def _crawl(self) -> List[Dict]:
        results = []
        queue   = [(self.target, 0)]
        base    = urllib.parse.urlparse(self.target).netloc

        while queue and len(self.visited) < self.max_pages:
            url, depth = queue.pop(0)
            if url in self.visited:
                continue
            self.visited.add(url)

            try:
                r = self.session.get(url, timeout=12, allow_redirects=True)
                self.req_count += 1
                page = self._parse_page(url, r.text, r.headers)
                results.append(page)

                if depth < self.depth:
                    for link in page["links"]:
                        parsed = urllib.parse.urlparse(link)
                        if not parsed.netloc or parsed.netloc == base:
                            abs_link = urllib.parse.urljoin(self.target, link)
                            # Skip non-HTML resources
                            if re.search(r'\.(jpg|jpeg|png|gif|svg|ico|css|js|pdf|zip|exe|woff)(\?|$)', abs_link, re.I):
                                continue
                            if abs_link not in self.visited:
                                queue.append((abs_link, depth + 1))
            except Exception as e:
                results.append({"url": url, "forms": [], "params": [], "links": [], "headers": {}})

            time.sleep(self.delay * 0.2)

        return results

    def _parse_page(self, url, html, headers) -> Dict:
        try:
            soup = BeautifulSoup(html, "html.parser")
        except Exception:
            return {"url": url, "forms": [], "params": [], "links": [], "headers": dict(headers)}

        forms = []
        for form in soup.find_all("form"):
            action = urllib.parse.urljoin(url, form.get("action") or url)
            method = (form.get("method") or "GET").upper()
            fields = []
            for inp in form.find_all(["input","textarea","select"]):
                name = inp.get("name")
                if name:
                    fields.append({"name": name, "type": inp.get("type","text"),
                                   "value": inp.get("value","")})
            forms.append({"action": action, "method": method, "fields": fields})

        links = [a["href"] for a in soup.find_all("a", href=True) if a["href"]]

        parsed = urllib.parse.urlparse(url)
        params = list(urllib.parse.parse_qs(parsed.query).keys())

        return {"url": url, "forms": forms, "params": params,
                "links": links, "headers": dict(headers)}

    # ─── Task builder ─────────────────────────────────────────
    def _build_tasks(self, pages: List[Dict]) -> List[Dict]:
        tasks = []
        seen  = set()

        for page in pages:
            url = page["url"]

            for vtype in self.checks:
                fn = CHECK_MAP.get(vtype)
                if not fn:
                    continue

                affinity = PARAM_AFFINITY.get(vtype, set())

                # ── Headers: one task per page ───────────────
                if vtype == "headers":
                    key = ("headers", url)
                    if key not in seen:
                        seen.add(key)
                        tasks.append({"type":"headers","url":url,"method":"GET",
                                      "param":None,"payload":None,
                                      "headers":page.get("headers",{})})
                    continue

                # ── URL params ───────────────────────────────
                for param in page.get("params", []):
                    if affinity and param.lower() not in affinity:
                        continue  # skip irrelevant params for this check
                    parsed = urllib.parse.urlparse(url)
                    base_url = urllib.parse.urlunparse(parsed._replace(query=""))
                    key = (vtype, base_url, param)
                    if key not in seen:
                        seen.add(key)
                        # For IDOR pass the current ID value as payload
                        qs = urllib.parse.parse_qs(parsed.query)
                        payload = qs.get(param, ["1"])[0]
                        tasks.append({"type":vtype,"url":url,"method":"GET",
                                      "param":param,"payload":payload})

                # ── Forms ────────────────────────────────────
                for form in page.get("forms", []):
                    for field in form["fields"]:
                        fname = field["name"]
                        ftype = field.get("type","text")
                        if ftype in ("submit","button","image","reset","file"):
                            continue
                        if affinity and fname.lower() not in affinity:
                            continue
                        key = (vtype, form["action"], fname)
                        if key not in seen:
                            seen.add(key)
                            all_fields = {f["name"]: f.get("value","test")
                                          for f in form["fields"]}
                            tasks.append({
                                "type":vtype, "url":form["action"],
                                "method":form["method"], "param":fname,
                                "payload":field.get("value","1"),
                                "all_fields": all_fields
                            })

                # ── Fallback: inject common params on page URL ─
                if not page.get("params") and not page.get("forms"):
                    for param in list(affinity)[:3]:
                        key = (vtype, url, param)
                        if key not in seen:
                            seen.add(key)
                            tasks.append({"type":vtype,"url":url,"method":"GET",
                                          "param":param,"payload":"1"})

        return tasks

    def _emit(self, q, msg_type, log_level="info", message="", **kw):
        payload = {"type": msg_type}
        if msg_type == "log":
            payload["level"]   = log_level
            payload["message"] = message
        payload.update(kw)
        q.put(payload)
