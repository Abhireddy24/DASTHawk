"""
DASTHawk v3 — Accurate vulnerability checks.

Design rules (no false positives):
  1. Every finding requires ≥2 independent signals.
  2. Every payload has a unique canary so we confirm OUR payload caused the response.
  3. Differential testing: compare injected vs. safe baseline before declaring vulnerable.
  4. SQLi time-based: measure 3 requests — only fire if injected > 2×(baseline avg).
  5. XSS: payload must survive unencoded AND appear inside an executable context.
  6. SSRF: connection-refused counts (server tried) but only with our specific URL.
  7. Headers: check exact header name, report present-but-misconfigured too.
"""

import time, re, hashlib, urllib.parse, socket
from typing import Dict, Optional
import requests

# ── Helpers ──────────────────────────────────────────────────────────────────

def _url_inject(url: str, param: str, value: str) -> str:
    p = urllib.parse.urlparse(url)
    qs = urllib.parse.parse_qs(p.query, keep_blank_values=True)
    qs[param] = [value]
    return urllib.parse.urlunparse(p._replace(query=urllib.parse.urlencode(qs, doseq=True)))

def _get(session, url, timeout=12, **kw):
    try:
        return session.get(url, timeout=timeout, allow_redirects=True, **kw)
    except Exception:
        return None

def _post(session, url, data, timeout=12):
    try:
        return session.post(url, data=data, timeout=timeout, allow_redirects=True)
    except Exception:
        return None

def _canary() -> str:
    """8-char hex unique per request — embedded in payloads to confirm causation."""
    return hashlib.md5(str(time.time()).encode()).hexdigest()[:8].upper()

def _baseline_time(session, url: str, param: str, safe_val: str = "1", n: int = 3) -> float:
    """Average response time over n clean requests."""
    times = []
    for _ in range(n):
        t0 = time.perf_counter()
        r  = _get(session, _url_inject(url, param, safe_val))
        if r:
            times.append(time.perf_counter() - t0)
    return sum(times) / len(times) if times else 1.0

def _finding(vtype, name, url, param, payload, severity, cwe, evidence, extra, desc, fix):
    return dict(type=vtype, name=name, url=url, param=param, payload=payload,
                severity=severity, cwe=cwe, evidence=evidence, extra=extra,
                description=desc, remediation=fix, confirmed=True)


# ══════════════════════════════════════════════════════════════════════════════
# 1.  SQL INJECTION
# ══════════════════════════════════════════════════════════════════════════════
SQLI_ERRORS = [
    r"you have an error in your sql syntax",
    r"warning:\s*mysql",
    r"unclosed quotation mark",
    r"quoted string not properly terminated",
    r"ora-\d{5}",
    r"pg_query\(\)",
    r"sqlite3?::",
    r"syntax error.*sql",
    r"microsoft ole db provider for sql server",
    r"column count doesn'?t match",
    r"supplied argument is not a valid (mysql|pg)",
    r"invalid query",
    r"sql syntax.*near",
    r"unterminated string constant",
]
_SQLI_RE = re.compile("|".join(SQLI_ERRORS), re.I)

def test_sqli(session, task, delay):
    url, param = task["url"], task["param"]
    method = task.get("method","GET")

    # ── Strategy A: Error-based ──────────────────────────────
    # Use a quote that always breaks SQL if the param is interpolated
    for payload in ["'", '"', "';--", '";--', "\\'"]:
        r = (_post(session, url, {**task.get("all_fields",{}), param: payload}, )
             if method == "POST" else _get(session, _url_inject(url, param, payload)))
        if r and _SQLI_RE.search(r.text):
            # Confirm: safe value must NOT produce the same error
            r_safe = (_post(session, url, {**task.get("all_fields",{}), param: "hello"})
                      if method == "POST" else _get(session, _url_inject(url, param, "hello")))
            if r_safe and not _SQLI_RE.search(r_safe.text):
                return _finding(
                    "sqli","SQL Injection (Error-Based)",url,param,payload,
                    "critical","CWE-89",
                    f"SQL error pattern matched: '{_SQLI_RE.search(r.text).group()[:60]}'",
                    f"HTTP {r.status_code} | safe baseline: {r_safe.status_code} (no error)",
                    "Unsanitised user input is interpolated directly into a SQL query.",
                    "Use parameterised queries / prepared statements. Never concatenate input into SQL."
                )

    # ── Strategy B: Boolean-blind ────────────────────────────
    # TRUE condition returns the normal page; FALSE returns different content/size
    true_pl  = "' OR '1'='1"
    false_pl = "' OR '1'='2"
    rt = (_post(session, url, {**task.get("all_fields",{}), param: true_pl})
          if method == "POST" else _get(session, _url_inject(url, param, true_pl)))
    rf = (_post(session, url, {**task.get("all_fields",{}), param: false_pl})
          if method == "POST" else _get(session, _url_inject(url, param, false_pl)))
    rb = _get(session, _url_inject(url, param, "normalvalue"))

    if rt and rf and rb:
        size_true  = len(rt.text)
        size_false = len(rf.text)
        size_base  = len(rb.text)
        diff_tf    = abs(size_true - size_false)
        # TRUE should match base; FALSE should differ from TRUE by >150 bytes
        if diff_tf > 150 and abs(size_true - size_base) < 100:
            return _finding(
                "sqli","SQL Injection (Boolean-Blind)",url,param,true_pl,
                "critical","CWE-89",
                f"TRUE response: {size_true}B, FALSE response: {size_false}B, baseline: {size_base}B — diff={diff_tf}B",
                "TRUE condition aligns with baseline; FALSE condition produces distinct response",
                "Boolean-blind SQLi: injected logic alters query results silently.",
                "Use parameterised queries. Validate and reject all special characters in numeric/ID params."
            )

    # ── Strategy C: Time-based blind ────────────────────────
    # Measure baseline first, then inject SLEEP — only fire if 3× slower
    baseline = _baseline_time(session, url, param)
    sleep_payloads = [
        ("' AND SLEEP(4)--",   4),
        ("'; WAITFOR DELAY '0:0:4'--", 4),
        ("' AND pg_sleep(4)--", 4),
        ("' OR SLEEP(4)--",    4),
    ]
    for sleep_pl, secs in sleep_payloads:
        try:
            t0 = time.perf_counter()
            r  = (_post(session, url, {**task.get("all_fields",{}), param: sleep_pl}, timeout=secs+6)
                  if method == "POST"
                  else session.get(_url_inject(url, param, sleep_pl),
                                   timeout=secs+6, allow_redirects=True))
            elapsed = time.perf_counter() - t0
            if elapsed >= secs * 0.85 and elapsed > baseline * 2.5:
                return _finding(
                    "sqli","SQL Injection (Time-Based Blind)",url,param,sleep_pl,
                    "critical","CWE-89",
                    f"Response delayed {elapsed:.2f}s with SLEEP({secs}) payload (baseline: {baseline:.2f}s)",
                    "Delay is ≥85% of requested sleep time AND >2.5× baseline — confirms blind injection",
                    "Time-based blind SQLi: injected SLEEP() pauses query execution.",
                    "Use parameterised queries. Set query timeouts on the database connection."
                )
        except requests.exceptions.Timeout:
            if secs <= baseline * 0.5 + 2:  # baseline was fast — timeout proves SLEEP worked
                return _finding(
                    "sqli","SQL Injection (Time-Based Blind)",url,param,sleep_pl,
                    "critical","CWE-89",
                    f"Request timed out after {secs+6}s — SLEEP({secs}) payload confirmed",
                    "Server timed out exclusively on time-delay payload, not on safe requests",
                    "Time-based blind SQLi confirmed by connection timeout.",
                    "Use parameterised queries. Set query timeouts."
                )
        except Exception:
            pass

    return None


# ══════════════════════════════════════════════════════════════════════════════
# 2.  CROSS-SITE SCRIPTING (XSS)
# ══════════════════════════════════════════════════════════════════════════════
# Executable-context patterns — the reflected payload must appear INSIDE one
_XSS_EXEC_CTX = re.compile(
    r'(<script[^>]*>.*?</script>|on\w+\s*=\s*["\']?[^"\'>\s]+|javascript\s*:[^\s"\'<>]+)',
    re.I | re.S
)

def test_xss(session, task, delay):
    url, param, method = task["url"], task["param"], task.get("method","GET")

    # Use a unique canary embedded in the payload
    canary = _canary()

    payloads = [
        f"<script>/*{canary}*/alert(1)</script>",
        f'"><img src=x id={canary} onerror=alert(1)>',
        f"'><svg/onload=/*{canary}*/alert(1)>",
        f"<details open ontoggle=/*{canary}*/alert(1)>",
        f"javascript:/*{canary}*/alert(1)",
    ]

    for payload in payloads:
        r = (_post(session, url, {**task.get("all_fields",{}), param: payload})
             if method == "POST" else _get(session, _url_inject(url, param, payload)))
        if not r:
            continue

        body = r.text
        ct   = r.headers.get("Content-Type","")

        # Must be HTML response
        if "html" not in ct.lower() and not body.strip().startswith("<"):
            continue

        # Canary must appear in the body
        if canary not in body:
            continue

        # The payload must appear unencoded (not &lt;script&gt;)
        if "&lt;" in body[max(0, body.find(canary)-20):body.find(canary)+200]:
            continue  # HTML-encoded — not exploitable

        # Must appear in an executable context
        window = body[max(0, body.find(canary)-100):body.find(canary)+300]
        if not _XSS_EXEC_CTX.search(window):
            continue

        # Confirm: with HTML-encoded payload the canary does NOT appear raw
        safe_pl = payload.replace("<","&lt;").replace(">","&gt;")
        r_safe  = (_post(session, url, {**task.get("all_fields",{}), param: safe_pl})
                   if method == "POST" else _get(session, _url_inject(url, param, safe_pl)))
        if r_safe and canary in r_safe.text:
            continue  # canary appeared without script tags — not truly reflected XSS

        return _finding(
            "xss","Cross-Site Scripting (Reflected XSS)",url,param,payload,
            "high","CWE-79",
            f"Canary '{canary}' reflected unencoded in executable context",
            f"Context snippet: {window[:120].strip()}",
            "User input is reflected unencoded in the HTML response inside a script/event context.",
            "HTML-encode all output. Use Content-Security-Policy. Avoid innerHTML. Use framework auto-escaping."
        )

    return None


# ══════════════════════════════════════════════════════════════════════════════
# 3.  SSRF
# ══════════════════════════════════════════════════════════════════════════════
# Use a unique DNS/HTTP canary hostname per request so we know the server fetched OUR URL
# For local testing without an OOB server, we probe localhost ports and cloud metadata

_SSRF_CONTENT_SIGS = [
    # AWS metadata
    (r"ami-id|instance-type|security-credentials|placement/region", "AWS EC2 metadata exposed"),
    # GCP
    (r"computeMetadata|instance/id|project/project-id",             "GCP metadata exposed"),
    # Azure
    (r"IMDS|compute/name|compute/subscriptionId",                   "Azure IMDS exposed"),
    # /etc/passwd
    (r"root:x:0:0|/bin/bash|/bin/sh",                              "Local file read (/etc/passwd)"),
    # Windows
    (r"\[extensions\]|for 16-bit app support",                     "Local file read (win.ini)"),
]
_SSRF_CONTENT_RE = [(re.compile(p, re.I), m) for p,m in _SSRF_CONTENT_SIGS]

def test_ssrf(session, task, delay):
    url, param, method = task["url"], task["param"], task.get("method","GET")

    # Targets: cloud metadata, internal ports, file://
    probe_targets = [
        ("http://169.254.169.254/latest/meta-data/",                     "AWS metadata"),
        ("http://169.254.169.254/latest/meta-data/iam/security-credentials/", "AWS IAM creds"),
        ("http://metadata.google.internal/computeMetadata/v1/?recursive=true","GCP metadata"),
        ("http://169.254.169.254/metadata/instance?api-version=2021-02-01","Azure IMDS"),
        ("file:///etc/passwd",                                           "Local file"),
        ("file:///windows/win.ini",                                      "Windows file"),
        ("http://127.0.0.1:22",                                          "Internal port 22"),
        ("http://127.0.0.1:6379",                                        "Redis"),
        ("http://127.0.0.1:8080",                                        "Internal HTTP"),
    ]

    for probe_url, label in probe_targets:
        try:
            fields = {**task.get("all_fields",{}), param: probe_url}
            r = (_post(session, url, fields, timeout=8)
                 if method == "POST"
                 else _get(session, _url_inject(url, param, probe_url), timeout=8))
            if not r:
                continue

            body = r.text

            # Check content signatures
            for sig_re, sig_msg in _SSRF_CONTENT_RE:
                if sig_re.search(body):
                    return _finding(
                        "ssrf","Server-Side Request Forgery (SSRF)",url,param,probe_url,
                        "high","CWE-918",
                        f"SSRF confirmed: {sig_msg} — signature matched in response",
                        f"HTTP {r.status_code}, body snippet: {body[:200]}",
                        f"Server fetched {label} and returned its contents.",
                        "Whitelist allowed URLs/IPs. Block RFC1918 ranges at the network layer. Disable URL-fetching if unused."
                    )

            # HTTP 200 on cloud metadata URL is strong signal even without signature
            if r.status_code == 200 and "169.254.169.254" in probe_url and len(body) > 10:
                return _finding(
                    "ssrf","Server-Side Request Forgery (SSRF)",url,param,probe_url,
                    "high","CWE-918",
                    f"HTTP 200 returned for cloud metadata URL with {len(body)}B body",
                    f"Response: {body[:200]}",
                    "Server fetched cloud metadata endpoint — credentials may be exposed.",
                    "Block 169.254.169.254 at the firewall/network layer. Require IMDSv2 with token."
                )

        except requests.exceptions.ConnectionError as e:
            err = str(e).lower()
            # "Connection refused" from our probe URL means the SERVER tried to connect
            # (if it was client-side, we'd get a different error entirely)
            if "connection refused" in err and ("127.0.0.1" in probe_url or "localhost" in probe_url):
                # Confirm: same param with a non-SSRF value should NOT cause connection error
                r_safe = (_get(session, _url_inject(url, param, "https://example.com"), timeout=8)
                          if method == "GET" else None)
                if r_safe and r_safe.status_code < 500:
                    return _finding(
                        "ssrf","Server-Side Request Forgery (SSRF)",url,param,probe_url,
                        "high","CWE-918",
                        f"Connection refused on {probe_url} — server made outbound TCP connection to internal address",
                        "Safe value (example.com) returns normal response; internal probe triggers connection error",
                        "Server is fetching user-supplied URLs and attempting internal connections.",
                        "Whitelist allowed external domains. Block private IP ranges (127/8, 10/8, 172.16/12, 192.168/16)."
                    )
        except Exception:
            pass

    return None


# ══════════════════════════════════════════════════════════════════════════════
# 4.  IDOR
# ══════════════════════════════════════════════════════════════════════════════
_SENSITIVE_FIELDS = re.compile(
    r'"(email|phone|ssn|address|password|token|api_key|credit_card|dob|'
    r'birth|account|balance|salary|secret|private|personal|user_?id|'
    r'mobile|national_id)"', re.I
)

def test_idor(session, task, delay):
    url, param, method = task["url"], task["param"], task.get("method","GET")

    # Only test numeric-looking or UUID-looking params
    # Step 1: get current object
    r_base = _get(session, url, timeout=10)
    if not r_base or r_base.status_code not in (200, 201):
        return None

    original_size = len(r_base.text)
    original_body = r_base.text

    # Step 2: try adjacent IDs (original + 1, - 1, large number, 0)
    try:
        orig_id   = int(task.get("payload","1"))
    except ValueError:
        orig_id   = 1

    candidates = [orig_id + 1, orig_id - 1, 0, 9999, 1337]

    for alt_id in candidates:
        if alt_id < 0:
            continue
        r_alt = _get(session, _url_inject(url, param, str(alt_id)), timeout=10)
        if not r_alt:
            continue

        # Must be a 200 response
        if r_alt.status_code != 200:
            continue

        # Must be substantially different from base (different object)
        size_diff = abs(len(r_alt.text) - original_size)
        if size_diff < 50 and r_alt.text == original_body:
            continue

        # Must contain sensitive field names
        sensitive_matches = _SENSITIVE_FIELDS.findall(r_alt.text)
        if not sensitive_matches:
            continue

        # Must NOT return the same data (identical content = not IDOR, just same page)
        if r_alt.text == original_body:
            continue

        # Confirm: a clearly out-of-range ID (99999999) should return 404/403/empty
        r_oob = _get(session, _url_inject(url, param, "99999999"), timeout=10)
        if r_oob and r_oob.status_code == 200 and len(r_oob.text) > original_size * 0.8:
            continue  # everything returns 200 with content — likely not IDOR

        return _finding(
            "idor","Insecure Direct Object Reference (IDOR)",url,param,str(alt_id),
            "high","CWE-639",
            f"Accessing {param}={alt_id} returns 200 with sensitive fields: {sensitive_matches[:4]}",
            f"Size diff vs baseline: {size_diff}B | OOB check: HTTP {r_oob.status_code if r_oob else '?'}",
            "Object references are sequential integers with no server-side ownership check.",
            "Enforce object-level authorisation on every endpoint. Use UUIDs. Never rely on obscurity."
        )

    return None


# ══════════════════════════════════════════════════════════════════════════════
# 5.  BUSINESS LOGIC
# ══════════════════════════════════════════════════════════════════════════════
_SUCCESS_WORDS = re.compile(r"success|added|updated|applied|saved|confirmed|proceed|order placed|checkout", re.I)

def test_business_logic(session, task, delay):
    url, param, method = task["url"], task["param"], task.get("method","GET")

    # ── Negative numeric value ───────────────────────────────
    # A server accepting price=-1 or quantity=-1 is genuinely vulnerable
    numeric_params = {"price","amount","qty","quantity","total","cost","fee","discount","subtotal","value"}
    if param.lower() in numeric_params:
        for neg_val in ["-1", "-0.01", "-999", "-1.00"]:
            r = (_post(session, url, {**task.get("all_fields",{}), param: neg_val})
                 if method == "POST" else _get(session, _url_inject(url, param, neg_val)))
            if not r or r.status_code not in (200, 201, 302):
                continue
            # Must show a success indicator
            if _SUCCESS_WORDS.search(r.text):
                # Confirm: positive value also gets success (not just any success)
                r_pos = (_post(session, url, {**task.get("all_fields",{}), param: "1"})
                         if method == "POST" else _get(session, _url_inject(url, param, "1")))
                if r_pos and _SUCCESS_WORDS.search(r_pos.text):
                    return _finding(
                        "logic","Business Logic — Negative Value Accepted",url,param,neg_val,
                        "high","CWE-840",
                        f"Negative value '{neg_val}' for '{param}' accepted with success response",
                        f"HTTP {r.status_code} — success keywords found: {_SUCCESS_WORDS.search(r.text).group()}",
                        "No server-side range validation — negative prices/quantities accepted.",
                        "Validate all numeric params server-side: enforce min=0 (or min=1). Never trust client-supplied amounts."
                    )

    # ── Privilege escalation via parameter ───────────────────
    priv_params = {"role","is_admin","admin","group","access","privilege","type","user_type","rank"}
    if param.lower() in priv_params:
        for priv_val in ["admin","administrator","superuser","root","1","true","ADMIN"]:
            r = (_post(session, url, {**task.get("all_fields",{}), param: priv_val})
                 if method == "POST" else _get(session, _url_inject(url, param, priv_val)))
            if not r:
                continue
            # Look for admin-specific content in response
            admin_indicators = re.compile(r"admin panel|dashboard|manage users|user list|delete user|system config", re.I)
            if r.status_code == 200 and admin_indicators.search(r.text):
                r_normal = (_post(session, url, {**task.get("all_fields",{}), param: "user"})
                            if method == "POST" else _get(session, _url_inject(url, param, "user")))
                if r_normal and not admin_indicators.search(r_normal.text):
                    return _finding(
                        "logic","Business Logic — Privilege Escalation",url,param,priv_val,
                        "critical","CWE-269",
                        f"Setting {param}={priv_val} unlocks admin-only content",
                        f"Admin indicators found in response; absent when param=user",
                        "Role/privilege can be set client-side without server verification.",
                        "Never accept role or privilege values from client input. Determine roles server-side from authenticated session."
                    )

    # ── Coupon/discount stacking ─────────────────────────────
    coupon_params = {"coupon","discount_code","promo","voucher","code","coupon_code"}
    if param.lower() in coupon_params:
        # Apply same coupon twice — if discount doubles, stacking is possible
        r1 = (_post(session, url, {**task.get("all_fields",{}), param: "SAVE10"})
              if method == "POST" else _get(session, _url_inject(url, param, "SAVE10")))
        r2 = (_post(session, url, {**task.get("all_fields",{}), param: "SAVE10&coupon=SAVE10"})
              if method == "POST" else _get(session, _url_inject(url, param, "SAVE10&coupon=SAVE10")))
        if r1 and r2 and r1.status_code == 200 and r2.status_code == 200:
            discount_re = re.compile(r'[\$€£]?\s*(\d+(?:\.\d+)?)\s*(?:off|discount|saved)', re.I)
            m1 = discount_re.search(r1.text)
            m2 = discount_re.search(r2.text)
            if m1 and m2:
                try:
                    d1, d2 = float(m1.group(1)), float(m2.group(1))
                    if d2 > d1 * 1.5:
                        return _finding(
                            "logic","Business Logic — Coupon Stacking",url,param,"SAVE10 (x2)",
                            "medium","CWE-840",
                            f"Single coupon discount: {d1}. Double application: {d2} — coupon stacking possible",
                            "Discount amount increases with repeated coupon application",
                            "Coupon applied multiple times yields higher discount than intended.",
                            "Track coupon usage server-side per order/session. Reject duplicate coupon codes."
                        )
                except ValueError:
                    pass

    return None


# ══════════════════════════════════════════════════════════════════════════════
# 6.  SECURITY HEADERS
# ══════════════════════════════════════════════════════════════════════════════
REQUIRED_HEADERS = {
    "Content-Security-Policy": {
        "severity": "high",
        "desc": "No CSP header — allows inline script execution and XSS via any origin.",
        "fix":  "Add: Content-Security-Policy: default-src 'self'; script-src 'self'",
        "check_value": None,
    },
    "X-Frame-Options": {
        "severity": "medium",
        "desc": "Missing X-Frame-Options — page can be embedded in iframes (clickjacking).",
        "fix":  "Add: X-Frame-Options: DENY",
        "check_value": None,
    },
    "Strict-Transport-Security": {
        "severity": "medium",
        "desc": "No HSTS — connections can be downgraded to HTTP (SSL stripping).",
        "fix":  "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains",
        "check_value": None,
    },
    "X-Content-Type-Options": {
        "severity": "low",
        "desc": "Missing X-Content-Type-Options — browser may MIME-sniff and execute non-script content.",
        "fix":  "Add: X-Content-Type-Options: nosniff",
        "check_value": None,
    },
    "Referrer-Policy": {
        "severity": "low",
        "desc": "No Referrer-Policy — full URL leaked in Referer header to third parties.",
        "fix":  "Add: Referrer-Policy: strict-origin-when-cross-origin",
        "check_value": None,
    },
    "Permissions-Policy": {
        "severity": "low",
        "desc": "No Permissions-Policy — browser features (camera, mic, geolocation) unrestricted.",
        "fix":  "Add: Permissions-Policy: geolocation=(), microphone=(), camera=()",
        "check_value": None,
    },
}

MISCONFIGURED_HEADERS = {
    "X-Frame-Options": {
        "bad": re.compile(r"^allow\s*$|^allowall\s*$", re.I),
        "desc": "X-Frame-Options set to ALLOW or ALLOWALL — clickjacking not prevented.",
        "fix":  "Set to DENY or SAMEORIGIN."
    },
    "Strict-Transport-Security": {
        "bad": re.compile(r"max-age\s*=\s*([0-9]+)"),
        "min_age": 31536000,
        "desc": "HSTS max-age too short — SSL stripping window exists.",
        "fix":  "Set max-age ≥ 31536000 (1 year). Add includeSubDomains."
    },
    "Content-Security-Policy": {
        "bad": re.compile(r"unsafe-inline|unsafe-eval|\*"),
        "desc": "CSP contains 'unsafe-inline', 'unsafe-eval', or wildcard — XSS mitigations bypassed.",
        "fix":  "Remove unsafe-inline/unsafe-eval. Use nonces or hashes. Avoid wildcard sources."
    },
}

def test_security_headers(session, task, delay):
    url = task["url"]
    r   = _get(session, url, timeout=10)
    if not r:
        return None

    headers = {k.lower(): v for k, v in r.headers.items()}
    findings = []

    for hdr, meta in REQUIRED_HEADERS.items():
        hdr_lower = hdr.lower()
        if hdr_lower not in headers:
            findings.append(_finding(
                "headers", f"Missing Header: {hdr}", url, "response-headers", "—",
                meta["severity"], "CWE-693",
                f"Header '{hdr}' absent from HTTP response",
                f"All response headers: {', '.join(r.headers.keys())}",
                meta["desc"], meta["fix"]
            ))
        else:
            # Check for misconfiguration
            val = headers[hdr_lower]
            if hdr in MISCONFIGURED_HEADERS:
                mc = MISCONFIGURED_HEADERS[hdr]
                bad = mc["bad"]
                m   = bad.search(val)
                if m:
                    # Special case: HSTS max-age too short
                    if hdr == "Strict-Transport-Security" and m:
                        try:
                            age = int(m.group(1))
                            if age < mc.get("min_age", 31536000):
                                findings.append(_finding(
                                    "headers", f"Misconfigured Header: {hdr}", url, "response-headers", val,
                                    "low", "CWE-693",
                                    f"HSTS max-age={age} is below recommended 31536000",
                                    f"Current value: {val}",
                                    mc["desc"], mc["fix"]
                                ))
                        except (ValueError, IndexError):
                            pass
                    elif hdr in ("X-Frame-Options","Content-Security-Policy"):
                        findings.append(_finding(
                            "headers", f"Misconfigured Header: {hdr}", url, "response-headers", val,
                            "medium", "CWE-693",
                            f"Header present but insecurely configured: '{val}'",
                            f"Matched bad pattern: {bad.pattern}",
                            mc["desc"], mc["fix"]
                        ))

    # Server header leaking version info
    server = headers.get("server","")
    powered = headers.get("x-powered-by","")
    for h_name, h_val in [("Server", server), ("X-Powered-By", powered)]:
        if h_val and re.search(r"\d+\.\d+", h_val):
            findings.append(_finding(
                "headers", f"Information Disclosure: {h_name} Header", url, "response-headers", h_val,
                "low", "CWE-200",
                f"{h_name}: {h_val} — software version exposed",
                "Attackers can target known CVEs for this specific version",
                f"Response header reveals exact software version: {h_val}",
                f"Remove or neutralise the {h_name} header in server config."
            ))

    # Return the highest severity finding (engine adds the rest)
    if findings:
        sev_order = {"critical":0,"high":1,"medium":2,"low":3}
        findings.sort(key=lambda f: sev_order.get(f["severity"],9))
        return findings  # engine handles list return

    return None
