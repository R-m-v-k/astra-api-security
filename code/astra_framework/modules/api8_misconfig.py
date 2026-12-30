import json
from modules.base_module import BaseModule, Finding
from typing import List


class MisconfigModule(BaseModule):
    OWASP_ID = "API8:2023"
    OWASP_NAME = "Security Misconfiguration"

    SENSITIVE_KEYWORDS = [
        "password", "secret", "key", "token", "credential",
        "database", "db_url", "debug", "stack_trace", "traceback",
        "internal", "private", "admin", "root",
    ]

    SECURITY_HEADERS = [
        "X-Content-Type-Options",
        "X-Frame-Options",
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-XSS-Protection",
    ]

    DEBUG_PATHS = [
        "/health", "/status", "/debug", "/info",
        "/actuator", "/actuator/health", "/actuator/env",
        "/_debug", "/console", "/phpinfo.php",
    ]

    def run(self, endpoints=None) -> List[Finding]:
        print(f"\n   {self.OWASP_ID}  {self.OWASP_NAME} ")
        owner_token = self.auth.get_token("user_a")

        self._test_debug_endpoints()
        self._test_cors(owner_token)
        self._test_security_headers()
        self._test_verbose_errors(owner_token)

        if not self.findings:
            print("  [+] No Security Misconfiguration vulnerabilities detected")
        return self.findings

    def _test_debug_endpoints(self):
        print("  [*] Testing for exposed debug/info endpoints...")
        for path in self.DEBUG_PATHS:
            http_resp = self.requester.get(path)
            if not http_resp or http_resp.status_code != 200:
                continue

            #  SPA-gate
            ctype = (http_resp.headers.get("Content-Type", "") or "").lower()
            if "text/html" in ctype:
                continue  
            body = http_resp.text or ""
            stripped = body.lstrip()
            if stripped[:15].lower().startswith("<!doctype") or stripped[:6].lower().startswith("<html"):
                continue  
            
            try:
                response_data = http_resp.json()
            except Exception:
                continue
            if not response_data:
                continue

           
            response_body = json.dumps(response_data).lower()
            is_match = [field_name for field_name in self.SENSITIVE_KEYWORDS if field_name in response_body]
            
            trivial = {"status", "ok", "time", "version", "uptime", "healthy"}
            meaningful = [field_name for field_name in is_match if field_name not in trivial]
            if meaningful:
                self.add_finding(
                    title=f"Security Misconfiguration  Sensitive data at {path}",
                    severity="Critical",
                    endpoint=path,
                    method="GET",
                    evidence={
                        "path": path,
                        "status_code": http_resp.status_code,
                        "content_type": ctype,
                        "sensitive_keywords_found": meaningful,
                        "response_preview": body[:400],
                        "auth_required": False,
                        "note": "Confirmed JSON response (not SPA fallback)",
                    },
                    description=(
                        f"Endpoint {path} publicly exposes sensitive configuration "
                        f"data including: {', '.join(meaningful)}"
                    ),
                    remediation=(
                        "Disable or restrict access to debug/health endpoints in production. "
                        "Never expose credentials, secrets, or internal config publicly."
                    ),
                )
                self.print_finding(self.findings[-1])

    def _test_cors(self, token: str = None):
        print("  [*] Testing CORS configuration...")
        http_resp = self.requester.send(
            "GET", "/",
            headers={"Origin": "https://evil.com"},
            token=token
        )

        if http_resp:
            acao = http_resp.headers.get("Access-Control-Allow-Origin", "")
            acac = http_resp.headers.get("Access-Control-Allow-Credentials", "")

            if acao == "*":
                self.add_finding(
                    title="Security Misconfiguration  Wildcard CORS origin",
                    severity="High",
                    endpoint="/",
                    method="GET",
                    evidence={
                        "Access-Control-Allow-Origin": acao,
                        "Access-Control-Allow-Credentials": acac,
                        "origin_sent": "https://evil.com",
                    },
                    description=(
                        "CORS is configured to allow all origins (*).\n"
                        "Any website can make cross-origin requests to this API."
                    ),
                    remediation=(
                        "Restrict CORS to specific trusted origins. "
                        "Never use wildcard (*) with credentials. "
                        "Validate Origin header against an allowlist."
                    ),
                )
                self.print_finding(self.findings[-1])

    def _test_security_headers(self):
        print("  [*] Checking security headers...")
        http_resp = self.requester.get("/")
        if not http_resp:
            return

        missing = [field_name for field_name in self.SECURITY_HEADERS if field_name not in http_resp.headers]
        if missing:
            self.add_finding(
                title="Security Misconfiguration  Missing security headers",
                severity="Medium",
                endpoint="/",
                method="GET",
                evidence={
                    "missing_headers": missing,
                    "present_headers": dict(http_resp.headers),
                },
                description=f"Security headers missing: {', '.join(missing)}",
                remediation=(
                    "Add all recommended security headers. "
                    "Use helmet.js (Node) or equivalent middleware."
                ),
                confidence="High",
            )
            self.print_finding(self.findings[-1])

    def _test_verbose_errors(self, token: str = None):
        print("  [*] Testing for verbose error messages...")
       
        http_resp = self.requester.get("/nonexistent-endpoint-xyz-12345")
        if http_resp and http_resp.status_code in [404, 500]:
            response_body = http_resp.text.lower()
            keywords = ["traceback", "stack trace", "exception", "error at line",
                        "sqlalchemy", "django", "flask", "fastapi", "uvicorn"]
            is_match = [field_name for field_name in keywords if field_name in response_body]
            if is_match:
                self.add_finding(
                    title="Security Misconfiguration  Verbose error messages",
                    severity="Medium",
                    endpoint="/nonexistent-endpoint-xyz",
                    method="GET",
                    evidence={
                        "status_code": http_resp.status_code,
                        "verbose_indicators": is_match,
                        "response_preview": http_resp.text[:300],
                    },
                    description="Error responses reveal internal framework details.",
                    remediation=(
                        "Return generic error messages to clients. "
                        "Log detailed errors server-side only."
                    ),
                )
                self.print_finding(self.findings[-1])
