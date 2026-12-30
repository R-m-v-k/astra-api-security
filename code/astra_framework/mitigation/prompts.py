from __future__ import annotations

import json
import re
from typing import Dict, List, Optional, Tuple

MODEL = "openai/gpt-oss-120b"

# Anything that looks like a credential is masked before it is sent to theprovider
_REDACTIONS: Tuple[Tuple["re.Pattern[str]", str], ...] = (
    
    (re.compile(r"\b(?:sk|pk|gsk|rk)-[A-Za-z0-9_\-]{12,}"), "<REDACTED_KEY>"),
    (re.compile(r"\bgsk_[A-Za-z0-9]{16,}"), "<REDACTED_KEY>"),
    
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*"),
     "<REDACTED_JWT>"),
    
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9\-._~+/=]{8,}"), r"\1 <REDACTED>"),
   
    (re.compile(
        r"""(?ix)
        (["']?\b [A-Za-z0-9_\-]*                       
        (?: password | passwd | pwd | secret | token | apikey | api[_-]?key
          | credential | private[_-]?key | auth[_-]?key | session | cookie
          | csrf )
        [A-Za-z0-9_\-]* \b ["']? \s* [:=] \s* )        
        (["']?) ([^"'\s,}\]]{3,}) \2                    
        """
    ), r"\1\2<REDACTED>\2"),
    
    (re.compile(r"(?i)\b(password|secret|api_key|token)=([^\s,)]{3,})"),
     r"\1=<REDACTED>"),
   
    (re.compile(r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{20,}"), "<REDACTED_HASH>"),
    (re.compile(r"\b[A-Fa-f0-9]{32,}\b"), "<REDACTED_HEX>"),
    
    (re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b"), "<REDACTED_B64>"),
    
    (re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"), "<REDACTED_EMAIL>"),
)



_CODE_UNSAFE = {4, 5}   

def redact(text: str, code: bool = False) -> str:
    """Mask credentials and personal data in text bound for the model.

    code=True is for Python source: only rules that match a whole token
    (keys, JWTs, hashes, emails...) are applied, so the code still parses."""
    if not text:
        return text
    for number, (pattern, replacement) in enumerate(_REDACTIONS):
        if code and number in _CODE_UNSAFE:
            continue
        text = pattern.sub(replacement, text)
    return text


CATEGORY_GUIDANCE: Dict[str, Dict[str, str]] = {
    "API3:2023": {
        "name": "Broken Object Property Level Authorization",
        "detector": (
            "ASTRA requests GET endpoints and flags any response body containing a "
            "sensitive key (password, hash, salt, secret, internal, pin, ssn, "
            "api_key, private_key...). For PUT/PATCH it sends role/admin/isAdmin/"
            "balance/credits/verified/approved and flags the change if any is echoed back."
        ),
        "rules": [
            "Never return secrets to the client. Build the response with an explicit "
            "allowlist of safe fields (e.g. id, username, email, role). Do not dump a "
            "stored record with **record or .dict().",
            "Do not expose internal fields such as internal_cost, password_hash, "
            "or cost/margin data on public or current-version routes.",
            "On update endpoints, read ONLY the fields the user is allowed to change "
            "from an explicit allowlist. Never loop over the request body assigning "
            "onto the record; that is mass assignment.",
            "Reject attempts to set role/admin/privilege/balance fields with HTTP 400 "
            "or 403 rather than silently ignoring them.",
        ],
    },
    "API4:2023": {
        "name": "Unrestricted Resource Consumption",
        "detector": (
            "ASTRA fires 50 rapid authenticated GET requests at a list endpoint "
            "within a few seconds and fires a finding if it never receives HTTP "
            "429. It separately checks the login endpoint and only complains when "
            "login is NOT throttled."
        ),
        "rules": [
            "Add a real rate limit on this route: an in-memory counter keyed by "
            "client IP with a time window. Return HTTP 429 with a JSON body once "
            "the limit is exceeded, and set a Retry-After header.",
            "The cap MUST trip within the detector's burst: all 50 requests come "
            "from one client in a few seconds, so a limit of 20 to 30 requests "
            "per 60-second window trips it reliably. A limit of 50 or higher "
            "means the burst finishes before the 429 ever appears and the "
            "vulnerability remains.",
            "Key the counter on the direct peer address: request.client.host in "
            "FastAPI. NEVER trust a client-supplied header such as "
            "X-Forwarded-For or X-Real-IP - this application is reached directly, "
            "those headers are attacker-controlled and would defeat the limit.",
            "Counters must be module-level so they persist across requests, and "
            "must prune old timestamps so memory does not grow unbounded.",
            "Do not add rate limiting to the login endpoint here - this target "
            "already throttles login and that behaviour is correct.",
        ],
    },
    "API5:2023": {
        "name": "Broken Function Level Authorization",
        "detector": (
            "ASTRA finds routes whose path/summary contains an admin keyword (admin, "
            "manage, internal, backoffice, root, staff...), calls them with a regular "
            "user token, and fires a finding on any 2xx. It then confirms with an admin "
            "token, so the endpoint must still work for a real admin."
        ),
        "rules": [
            "Check the CALLER'S ROLE, not merely that a token exists. Return HTTP 403 "
            "for any authenticated user without the required role.",
            "The check must be server-side and must run before any privileged data is "
            "read or returned.",
            "Keep the endpoint working for a genuine admin - the fix is authorisation, "
            "not deletion.",
        ],
    },
    "API6:2023": {
        "name": "Unrestricted Access to Sensitive Business Flows",
        "detector": (
            "ASTRA submits the same business action up to 5 times and fires a finding "
            "if it succeeds 3 or more times, and separately submits negative "
            "quantity/amount/price and fires a finding on any 2xx."
        ),
        "rules": [
            "Make the action single-use: record the redemption per user (or per order) "
            "server-side and return HTTP 409 when it is already used.",
            "Validate every numeric input. Reject quantity, amount, price, days that "
            "are not numbers, are negative, or are zero, with HTTP 400.",
            "Do not trust a client-supplied total or price; recompute it server-side.",
        ],
    },
    "API7:2023": {
        "name": "Server Side Request Forgery",
        "detector": (
            "ASTRA sends http://<target>/health and http://<target>/api-docs into each "
            "URL-accepting field, one field per request, and fires a finding if the "
            "response contains fetched_status, preview, content_type, or the fetched "
            "body - i.e. proof the server performed the request."
        ),
        "rules": [
            "Never fetch a URL the client supplies without validating it first.",
            "Allow-list by HOST, not just scheme. Resolve the hostname and reject it if "
            "it is loopback, private, link-local, or otherwise internal.",
            "Use the stdlib: urllib.parse to read the host, and ipaddress plus socket."
            "getaddrinfo to resolve it, then check ip.is_loopback, ip.is_private, "
            "ip.is_link_local, ip.is_reserved, ip.is_multicast and ip.is_unspecified.",
            "Only allow http/https, and reject a non-standard port if the feature does "
            "not need one.",
            "Return HTTP 400 with a clear message when the URL is rejected, and do NOT "
            "include the fetched body in the response.",
        ],
    },
    "API8:2023": {
        "name": "Security Misconfiguration",
        "detector": (
            "ASTRA checks three things: a wildcard Access-Control-Allow-Origin on GET /, "
            "missing security headers on GET / (X-Content-Type-Options, X-Frame-Options, "
            "Strict-Transport-Security, Content-Security-Policy, X-XSS-Protection), and a "
            "request to an unknown path returning 404/500 with traceback/stack trace/"
            "framework keywords in the body."
        ),
        "rules": [
            "Set an explicit allowlist of trusted origins, never '*'. If credentials are "
            "allowed, the origin must be echoed from the allowlist and Access-Control-"
            "Allow-Credentials must be 'true' only alongside a specific origin.",
            "Set all five security headers on every response, including error responses.",
            "Unknown routes must return a generic 404. Never render a traceback, and do "
            "not name the framework or the file path in the body.",
        ],
    },
    "API9:2023": {
        "name": "Improper Inventory Management",
        "detector": (
            "ASTRA probes documentation paths unauthenticated (/api-docs, /openapi.json, "
            "/redoc, /swagger...) and fires a finding on any 200 with a body over 50 "
            "characters. It also groups routes by their version prefix and fires a "
            "finding when two or more live generations of the same resource exist."
        ),
        "rules": [
            "If the reported path is NOT a function in this file (for example "
            "/openapi.json, which the web framework serves internally), block it in "
            "the HTTP middleware instead. Close ALL documentation and spec paths in "
            "that one place (/docs, /redoc, /openapi.json, /api-docs, /swagger): "
            "closing only the reported one makes the scanner report the next path "
            "it probes, and the fix is wasted.",
            "Require authentication for any documentation/spec route, or make it return "
            "HTTP 404/403 when a debug flag is off.",
            "Retire the deprecated version: return HTTP 410 Gone, or remove the route. "
            "Leaving it alive with different data is the finding.",
            "Prefer gating on an explicit DEBUG setting over deleting the route "
            "permanently, so the file still runs in development.",
        ],
    },
    "API10:2023": {
        "name": "Unsafe Consumption of APIs",
        "detector": (
            "ASTRA posts a marker containing a raw HTML tag to external-data endpoints "
            "and fires a finding if the marker comes back in the response, noting "
            "whether the raw tag survived."
        ),
        "rules": [
            "Never echo a received payload back verbatim.",
            "Validate and sanitise third-party or client-supplied data before use, and "
            "output-encode it when rendering. Escape < > & \" ' at minimum.",
            "Return only the fields the client needs, built server-side, not the raw "
            "inbound object.",
        ],
    },
}

SYSTEM_PROMPT = """You are a senior application-security engineer fixing a single \
Python function in a running FastAPI application.

You will be given:
  * ONE vulnerable function, exactly as it currently exists in the file;
  * a security finding from a static/dynamic scanner, including the evidence it
    collected;
  * the detection rules for the relevant OWASP API Security Top 10 category.

Return a corrected version of that ONE function.

Hard requirements:
  1. Keep the route decorator byte-identical (same verb, same path). Removing or
     changing it deletes the endpoint.
  2. Keep the function name and the exact parameter list unchanged. FastAPI binds
     path and query parameters by name.
  3. Change as little as possible. Do not refactor, rename, reorder, or
     "improve" anything unrelated to the vulnerability.
  4. Do not add new module-level functions, classes or globals. Everything the
     fix needs must live inside the function, or use names the file already
     imports.
  5. Prefer the Python standard library. If you genuinely need a module the file
     does not import, list it in "imports_to_add" and use it normally - but be
     sure it is in the standard library.
  6. The application must keep working. Other routes, module state, and startup
     behaviour must be unaffected. The function must still return a valid
     response for legitimate requests.
  7. The fix must actually stop the attack, not merely make the evidence look
     different. Fix the mechanism, not the symptom.

Output format - a single JSON object, no prose, no markdown fence:
{
  "target_function": "<the name of the function you actually changed>",
  "function_code": "<the complete corrected function, including its decorator, as source text>",
  "explanation": "<2-4 sentences: what was wrong and what you changed>",
  "imports_to_add": ["<one import statement, e.g. 'import ipaddress'>"],
  "confidence": "high" | "medium" | "low"
}

If the endpoint you were shown is correct but the defect actually lives in a
helper it calls, return that helper's corrected source in "function_code" and
its name in "target_function". Only ever change ONE of the functions shown to
you, and only if it is the real cause."""


def _evidence_block(finding: Dict) -> str:
    evidence = finding.get("evidence") or {}
    if not evidence:
        return "(no structured evidence captured)"
    lines = []
    for key, value in evidence.items():
        rendered = json.dumps(value, default=str) if not isinstance(value, str) else value
        if len(rendered) > 400:
            rendered = rendered[:400] + " ...[truncated]"
        lines.append(f"  - {key}: {redact(rendered)}")
    return "\n".join(lines)


def build_user_prompt(finding: Dict, function_source: str, extra: str = "",
                      related: Optional[List[Tuple[str, str, str]]] = None) -> str:
    
    owasp_id = finding.get("owasp_id", "")
    guidance = CATEGORY_GUIDANCE.get(owasp_id)
    category_name = guidance["name"] if guidance else owasp_id

   
    parts = [
        f"## Scanner finding",
        f"  category     : {owasp_id} {category_name}",
        f"  title        : {redact(str(finding.get('title','')))}",
        f"  severity     : {finding.get('severity','')}",
        f"  endpoint     : {finding.get('method','')} {finding.get('endpoint','')}",
        f"  what the scanner saw:\n{_evidence_block(finding)}",
        f"  scanner's description:\n    {redact(finding.get('description','').strip())}",
    ]

    if guidance:
        parts += [
            "",
            f"## How {owasp_id} is detected here",
            f"  {guidance['detector']}",
            "",
            "## Rules your fix must satisfy",
        ]
        parts += [f"  {i}. {rule}" for i, rule in enumerate(guidance["rules"], 1)]
    else:
        parts += ["", "## Rules",
                  "  1. Apply the standard secure fix for this category, minimally."]

    parts += [
        "",
        "## The vulnerable endpoint handler (the reported endpoint)",
        "```python",
        redact(function_source, code=True).rstrip(),
        "```",
    ]

    if related:
        parts += [
            "",
            "## Other module-level functions in the same file (READ-ONLY context)",
            "These are shown so you can see where the endpoint gets its data. If the",
            "real defect is in one of them, change that one instead - but change only",
            "one function in total.",
        ]
        for name, kind, source in related:
            parts += ["", f"### {name}   [{kind}]", "```python",
                      redact(source, code=True).rstrip(), "```"]

    if extra:
        parts += ["", "## Additional context", extra]

    parts += [
        "",
        "## Output",
        "Return ONLY the JSON object described in the system prompt. "
        "\"target_function\" must be the name of the function you changed, and "
        "\"function_code\" must be that function's complete corrected source "
        "(including its decorator), indented to match the original.",
    ]
    return "\n".join(parts)
