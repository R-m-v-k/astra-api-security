import re
import time
from typing import List, Dict, Optional

ADMIN_WORDS   = ["admin", "administrator", "manage", "management", "internal",
                 "backoffice", "root", "superuser", "privileged", "staff"]
WRITE_METHODS = ["POST", "PUT", "PATCH", "DELETE"]
ID_WORDS      = ["id", "uuid", "guid", "pk", "_id", "objectid", "key", "no", "num"]
URL_PARAM_WORDS = ["url", "uri", "link", "src", "href", "callback", "webhook",
                   "redirect", "next", "dest", "target", "fetch", "load",
                   "import", "proxy", "site", "domain", "host", "feed", "endpoint"]
CONSUME_WORDS = ["import", "fetch", "proxy", "external", "integration", "webhook",
                 "callback", "sync", "pull", "consume", "gateway", "payment"]
BUSINESS_WORDS = ["coupon", "promo", "discount", "voucher", "order", "purchase",
                  "checkout", "cart", "payment", "transfer", "redeem", "apply",
                  "booking", "reserve", "vote", "like", "invite"]
VERSION_RE = re.compile(r"/(v\d+|api/v\d+|beta|alpha|test|dev|internal|legacy|old|deprecated)(/|$)", re.I)

SSRF_PAYLOADS = [
    "http://169.254.169.254/latest/meta-data/",
    "http://127.0.0.1:22",
    "http://localhost:80",
    "http://metadata.google.internal/",
    "file:///etc/passwd",
]


class GenericStrategiesMixin:

    def _norm(self, endpoints) -> List[Dict]:
        output_buf = []
        for record_item in (endpoints or []):
            if not isinstance(record_item, dict):
                continue
            output_buf.append({
                "path": record_item.get("path", ""),
                "method": (record_item.get("method", "GET") or "GET").upper(),
                "path_params": record_item.get("path_params", []),
                "has_id_param": record_item.get("has_id_param", False),
                "summary": record_item.get("summary", ""),
                "requires_auth": record_item.get("requires_auth", True),
            })
        return output_buf

    def _fill_path(self, path: str, field_value="1") -> str:
        endpoint_def = re.sub(r"\{[^}/]+\}", str(field_value), path)
        endpoint_def = re.sub(r":[A-Za-z_][A-Za-z0-9_]*", str(field_value), endpoint_def)
        endpoint_def = re.sub(r"<[^>/]+>", str(field_value), endpoint_def)
        return endpoint_def

    def _looks_admin(self, path: str, summary: str = "") -> bool:
        search_space = (path + " " + (summary or "")).lower()
        return any(http_resp in search_space for http_resp in ADMIN_WORDS)

    def generic_bfla(self, endpoints, actor_token, admin_token=None):
        endpoint_list = self._norm(endpoints)
        admin_like = [record_item for record_item in endpoint_list if self._looks_admin(record_item["path"], record_item["summary"])]
        if not admin_like:
            print("  [*] Generic BFLA: no admin-like endpoints in discovered set")
            return
        print(f"  [*] Generic BFLA: testing {len(admin_like)} admin-like endpoint(s) with a regular-user token...")
        already_seen = set()
        for record_item in admin_like:
            method, path = record_item["method"], self._fill_path(record_item["path"])
            field_name = f"{method}:{path}"
            if field_name in already_seen:
                continue
            already_seen.add(field_name)

            actor_resp = self.requester.send(method, path, token=actor_token)
            if not actor_resp or actor_resp.status_code not in (200, 201, 202, 204):
                continue

            admin_confirms = True
            if admin_token:
                admin_resp = self.requester.send(method, path, token=admin_token)
                admin_confirms = bool(admin_resp and admin_resp.status_code in (200, 201, 202, 204))

            if admin_confirms:
                self.add_finding(
                    title="BFLA - Regular user invoked privileged function",
                    severity="High",
                    endpoint=path,
                    method=method,
                    evidence={
                        "detection": "generic (keyword-identified admin endpoint)",
                        "matched_on": "path/summary admin keyword",
                        "regular_user": self.config.target.user_a.email,
                        "user_status": actor_resp.status_code,
                        "admin_confirmed_privileged": bool(admin_token),
                        "expected": "403 Forbidden for non-admin user",
                        "actual": f"{actor_resp.status_code} returned to regular user",
                    },
                    description=(
                        f"The endpoint {method} {path} appears to expose a privileged/"
                        f"administrative function, yet a standard user token receives a "
                        f"successful response. Function-level authorization is not enforced."
                    ),
                    remediation=(
                        "Enforce role/permission checks on privileged endpoints server-side. "
                        "Reject non-privileged callers with HTTP 403 regardless of endpoint knowledge."
                    ),
                    confidence="High" if admin_token else "Medium",
                )
                self.print_finding(self.findings[-1])

    def generic_rate_limiting(self, endpoints, token, attempts=30):
        endpoint_list = self._norm(endpoints)
        candidate_list = [record_item for record_item in endpoint_list
                      if record_item["method"] == "GET" and not record_item["has_id_param"]
                      and not re.search(r"\{|:|<", record_item["path"])
                      and not self._looks_admin(record_item["path"], record_item["summary"])]
        if not candidate_list:
            candidate_list = [record_item for record_item in endpoint_list
                          if record_item["method"] == "GET" and not record_item["has_id_param"]
                          and not re.search(r"\{|:|<", record_item["path"])]
        if not candidate_list:
            print("  [*] Generic rate-limit: no suitable list endpoint discovered")
            return
        target = candidate_list[0]["path"]
        print(f"  [*] Generic rate-limit: sending {attempts} rapid requests to {target}...")
        statuses = []
        for _ in range(attempts):
            http_resp = self.requester.get(target, token=token)
            statuses.append(http_resp.status_code if http_resp else None)
            if http_resp is not None and http_resp.status_code == 429:
                break
        throttled = any(record_item == 429 for record_item in statuses)
        completed = sum(1 for record_item in statuses if record_item in (200, 201))
        if not throttled and completed >= max(10, attempts // 2):
            self.add_finding(
                title="Unrestricted Resource Consumption - no rate limiting",
                severity="High",
                endpoint=target,
                method="GET",
                evidence={
                    "detection": "generic",
                    "requests_sent": len(statuses),
                    "successful": completed,
                    "any_429": throttled,
                    "expected": "429 Too Many Requests after a threshold",
                    "actual": "all requests completed without throttling",
                },
                description=(
                    f"The endpoint {target} served {completed} rapid requests with no "
                    f"throttling (no HTTP 429). This permits scraping, brute force, and "
                    f"denial-of-service by resource exhaustion."
                ),
                remediation="Apply per-user/per-IP rate limiting at the gateway or middleware.",
                confidence="High",
            )
            self.print_finding(self.findings[-1])

    def generic_ssrf(self, endpoints, token):
        endpoint_list = self._norm(endpoints)
        candidate_list = []
        for record_item in endpoint_list:
            search_space = (record_item["path"] + " " + record_item["summary"]).lower()
            param_hit = any(http_resp in search_space for http_resp in URL_PARAM_WORDS)
            consume_hit = any(http_resp in search_space for http_resp in CONSUME_WORDS)
            if param_hit or consume_hit:
                candidate_list.append(record_item)
        if not candidate_list:
            print("  [*] Generic SSRF: no URL-accepting endpoints identified")
            return
        print(f"  [*] Generic SSRF: probing {len(candidate_list)} URL-accepting endpoint(s) with an internal callback...")

        base = self.requester.base_url.rstrip("/")
        callbacks = [f"{base}/health", f"{base}/api-docs", "http://127.0.0.1:80",
                     "http://169.254.169.254/latest/meta-data/"]
        url_fields = ["url", "image_url", "imageUrl", "avatar_url", "avatarUrl",
                      "uri", "link", "src", "href", "webhook", "callback",
                      "import_url", "fetch_url", "remote", "source_url"]

        for record_item in candidate_list[:15]:
            method = record_item["method"] if record_item["method"] in WRITE_METHODS else "POST"
            path = self._fill_path(record_item["path"])
            fired = False
            for entry_row in callbacks[:2]:
                if fired:
                    break
                for field in url_fields:
                    body = {field: entry_row}
                    http_resp = self.requester.send(method, path, token=token, body=body)
                    if not http_resp:
                        continue
                    text = ""
                    try:
                        text = http_resp.text[:3000]
                    except Exception:
                        pass
                    looks_fetched = http_resp.status_code in (200, 201) and any(
                        http_method in text.lower() for http_method in ["fetched_status", "preview",
                                                    "\"status\":\"ok\"", "status\":\"ok",
                                                    "swagger-ui", "content_type",
                                                    "content-type", "fetched"])
                    if looks_fetched:
                        self.add_finding(
                            title="SSRF - server fetched attacker-controlled URL",
                            severity="Critical",
                            endpoint=path,
                            method=method,
                            evidence={
                                "detection": "generic (internal callback fetch confirmed)",
                                "url_field": field,
                                "callback_url": entry_row,
                                "response_status": http_resp.status_code,
                                "server_fetch_evidence": text[:300],
                                "expected": "URL validation / deny internal targets",
                                "actual": "server retrieved the supplied internal URL",
                            },
                            description=(
                                f"The endpoint {method} {path} accepted a client-supplied URL "
                                f"in field '{field}' and the server fetched it ({entry_row}). An attacker "
                                f"can make the server issue requests to internal services (SSRF)."
                            ),
                            remediation=(
                                "Validate and allow-list outbound URLs. Block internal ranges "
                                "(127.0.0.0/8, 169.254.0.0/16, RFC1918) and non-HTTP schemes."
                            ),
                            confidence="High",
                        )
                        self.print_finding(self.findings[-1])
                        fired = True
                        break

    def generic_business_logic(self, endpoints, token):
        endpoint_list = self._norm(endpoints)
        flows = []
        for record_item in endpoint_list:
            search_space = (record_item["path"] + " " + record_item["summary"]).lower()
            if record_item["method"] in WRITE_METHODS and any(w in search_space for w in BUSINESS_WORDS):
                flows.append(record_item)
        if not flows:
            print("  [*] Generic business-logic: no sensitive-flow endpoints identified")
            return
        print(f"  [*] Generic business-logic: testing {len(flows)} sensitive-flow endpoint(s)...")

        discovered_code = None
        for record_item in endpoint_list:
            if record_item["method"] == "GET" and "coupon" in record_item["path"].lower() and not record_item["has_id_param"]:
                r = self.requester.get(self._fill_path(record_item["path"]), token=token)
                try:
                    response_data = r.json() if r else None
                    if isinstance(response_data, list) and response_data:
                        discovered_code = (response_data[0].get("code") or response_data[0].get("coupon")
                                           or response_data[0].get("promo_code"))
                except Exception:
                    pass
                if discovered_code:
                    break

        SUCCESS_WORDS = ["applied", "success", "redeemed", "accepted", "ok",
                         "discount", "valid", "added", "created"]

        def _is_success(http_resp):
            if not http_resp or http_resp.status_code not in (200, 201):
                return False
            try:
                record_item = (http_resp.text or "").lower()
            except Exception:
                return False
            fail = any(http_resp in record_item for http_resp in ["invalid", "expired", "already", "limit",
                                        "denied", "error", "not allowed"])
            return (any(http_resp in record_item for http_resp in SUCCESS_WORDS)) and not fail

        for record_item in flows[:6]:
            method = record_item["method"] if record_item["method"] in WRITE_METHODS else "POST"
            path = self._fill_path(record_item["path"])

            code_val = discovered_code 
            accumulator = 0
            for _ in range(5):
                r = self.requester.send(method, path, token=token,
                                        body={"code": code_val, "coupon": code_val,
                                              "promo": code_val, "promo_code": code_val,
                                              "quantity": 1, "amount": 1})
                if _is_success(r):
                    accumulator += 1
            if accumulator >= 3:
                self.add_finding(
                    title="Business Flow Abuse - repeatable sensitive action",
                    severity="High",
                    endpoint=path,
                    method=method,
                    evidence={
                        "detection": "generic (repeatability test)",
                        "code_used": code_val,
                        "successful_repeats": f"{accumulator}/5",
                        "expected": "action limited / one-time / idempotent",
                        "actual": f"{accumulator}/5 repeated submissions accepted",
                    },
                    description=(
                        f"The sensitive business action {method} {path} succeeded {accumulator}/5 times "
                        f"on repeated submission of the same input, indicating no redemption / "
                        f"idempotency / anti-automation control (e.g. a coupon reusable indefinitely)."
                    ),
                    remediation="Track single-use tokens/redemptions server-side; add anti-automation controls.",
                    confidence="High" if accumulator >= 4 else "Medium",
                )
                self.print_finding(self.findings[-1])

            r = self.requester.send(method, path, token=token,
                                    body={"quantity": -5, "amount": -100, "price": -1})
            if r and r.status_code in (200, 201):
                self.add_finding(
                    title="Business Flow Abuse - negative value accepted",
                    severity="High",
                    endpoint=path,
                    method=method,
                    evidence={
                        "detection": "generic (negative-value test)",
                        "response_status": r.status_code,
                        "expected": "reject negative quantity/amount",
                        "actual": "negative value processed",
                    },
                    description=(
                        f"The endpoint {method} {path} accepted a negative quantity/amount, "
                        f"which can invert a business transaction (e.g. a credit instead of a charge)."
                    ),
                    remediation="Validate numeric business inputs server-side; reject non-positive values.",
                    confidence="Medium",
                )
                self.print_finding(self.findings[-1])

    def generic_inventory(self, endpoints, token):
        endpoint_list = self._norm(endpoints)

        doc_paths = ["/swagger-ui", "/swagger", "/api-docs", "/api/docs", "/redoc",
                     "/openapi.json", "/swagger.json", "/v2/api-docs", "/graphql"]
        for entry_row in doc_paths:
            http_resp = self.requester.get(entry_row, token=None)
            if http_resp and http_resp.status_code == 200 and len((http_resp.text or "")) > 50:
                self.add_finding(
                    title="Improper Inventory - API documentation exposed without auth",
                    severity="Medium",
                    endpoint=entry_row,
                    method="GET",
                    evidence={"detection": "generic", "status": http_resp.status_code,
                              "expected": "docs restricted in production",
                              "actual": "documentation publicly reachable"},
                    description=f"API documentation/spec at {entry_row} is reachable without authentication.",
                    remediation="Restrict or remove documentation endpoints in production.",
                    confidence="Medium",
                )
                self.print_finding(self.findings[-1])
                break

        versioned = {}
        for record_item in endpoint_list:
            http_method = VERSION_RE.search(record_item["path"])
            if http_method:
                base = VERSION_RE.sub("/", record_item["path"])
                versioned.setdefault(base, set()).add(http_method.group(1).lower())
        multi = {result_value: field_value for result_value, field_value in versioned.items() if len(field_value) > 1}
        if multi:
            example = next(iter(multi.items()))
            self.add_finding(
                title="Improper Inventory - multiple live API versions",
                severity="Medium",
                endpoint=example[0],
                method="GET",
                evidence={"detection": "generic", "versions_seen": sorted(example[1]),
                          "expected": "deprecated versions retired",
                          "actual": "multiple versions coexist"},
                description=(
                    "Multiple API versions are exposed simultaneously "
                    f"({', '.join(sorted(example[1]))}); older versions often lack the "
                    "security controls of the current one."
                ),
                remediation="Retire deprecated versions; inventory and gate all exposed versions.",
                confidence="Medium",
            )
            self.print_finding(self.findings[-1])
        if not multi:
            print("  [*] Generic inventory: no multi-version pattern in discovered set")

    def generic_unsafe_consumption(self, endpoints, token):
        endpoint_list = self._norm(endpoints)
        candidate_list = [record_item for record_item in endpoint_list
                      if record_item["method"] in WRITE_METHODS
                      and any(http_resp in (record_item["path"] + " " + record_item["summary"]).lower()
                              for http_resp in CONSUME_WORDS)]
        if not candidate_list:
            print("  [*] Generic unsafe-consumption: no external-data endpoints identified")
            return
        print(f"  [*] Generic unsafe-consumption: testing {len(candidate_list)} endpoint(s)...")
        marker = "ASTRA_RFL_7Q2<b>x</b>"
        payloads = {"message": marker, "data": marker, "value": marker,
                    "response": marker, "callback": marker, "result": marker,
                    "name": marker, "rider_name": marker, "status": "delivered",
                    "note": marker, "comment": marker}
        for record_item in candidate_list[:8]:
            method = record_item["method"] if record_item["method"] in WRITE_METHODS else "POST"
            path = self._fill_path(record_item["path"])
            http_resp = self.requester.send(method, path, token=token, body=payloads)
            if not http_resp:
                continue
            text = ""
            try:
                text = http_resp.text
            except Exception:
                pass
            if http_resp.status_code in (200, 201) and "ASTRA_RFL_7Q2" in (text or ""):
                raw_tag_reflected = "<b>x</b>" in text
                self.add_finding(
                    title="Unsafe Consumption - external data reflected unsanitised",
                    severity="Medium",
                    endpoint=path,
                    method=method,
                    evidence={
                        "detection": "generic (reflection probe)",
                        "marker": marker,
                        "reflected": True,
                        "raw_html_survived": raw_tag_reflected,
                        "response_preview": (text or "")[:300],
                        "expected": "validate/encode consumed data",
                        "actual": "injected payload reflected"
                                  + (" with raw HTML intact" if raw_tag_reflected else ""),
                    },
                    description=(
                        f"The endpoint {method} {path} consumes external/third-party data and "
                        f"reflected an injected payload"
                        + (" without output encoding (raw HTML preserved)" if raw_tag_reflected
                           else "") +
                        f", risking propagation of malicious data from a compromised upstream service."
                    ),
                    remediation="Validate, sanitise, and output-encode data received from external services before use.",
                    confidence="High" if raw_tag_reflected else "Medium",
                )
                self.print_finding(self.findings[-1])
