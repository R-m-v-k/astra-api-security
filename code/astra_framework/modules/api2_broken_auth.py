from modules.base_module import BaseModule, Finding
from typing import List
import base64
import json
import time


class BrokenAuthModule(BaseModule):

    OWASP_ID = "API2:2023"
    OWASP_NAME = "Broken Authentication"

    SENSITIVE_PATHS = [
        "/api/v1/users", "/api/v2/users", "/api/users",
        "/api/v1/profile", "/api/v1/me", "/api/me",
        "/api/v1/dashboard", "/api/dashboard",
        "/api/v1/admin", "/api/admin",
        "/api/v1/orders", "/api/v1/items",
        "/api/v1/documents", "/api/v1/files",
        "/api/v1/customers", "/api/v1/accounts",
        "/api/v1/settings", "/api/v1/config",
        "/identity/api/v2/user/dashboard",
        "/workshop/api/merchant/service_requests",
        "/community/api/v2/community/posts/recent",
        "/api/users", "/api/modules", "/api/attendance",
        "/api/enrollments",
    ]

    HEALTH_PATHS = [
        "/api/health", "/health", "/api/v1/health",
        "/api/status", "/api/debug", "/api/info",
        "/actuator/health", "/actuator/env",
    ]

    def run(self, endpoints=None) -> List[Finding]:
        print(f"\n   {self.OWASP_ID}  {self.OWASP_NAME} ")

        self._test_unauthenticated_access(endpoints)

        owner_token = self.auth.get_token("user_a")
        if owner_token:
            self._analyse_jwt(owner_token)
            self._test_jwt_none_algorithm(owner_token, endpoints)

        self._test_brute_force()

        self._test_user_enumeration()

        if not self.findings:
            print("  [+] No Broken Authentication issues detected")

        return self.findings

    def _is_real_api_response(self, http_resp) -> bool:
        if not http_resp:
            return False
        if http_resp.status_code != 200:
            return False
        if not http_resp.text or len(http_resp.text.strip()) == 0:
            return False

        content_type = http_resp.headers.get("Content-Type", "").lower()

        if "text/html" in content_type:
            return False

        if "application/json" in content_type:
            try:
                response_data = http_resp.json()
                if isinstance(response_data, dict) and len(response_data) == 0:
                    return False
                if isinstance(response_data, list) and len(response_data) == 0:
                    return False
                return True
            except Exception:
                return False

        try:
            response_data = http_resp.json()
            if isinstance(response_data, (dict, list)) and response_data:
                return True
        except Exception:
            pass

        return False

    def _test_unauthenticated_access(self, endpoints=None):
        print("  [*] Testing unauthenticated endpoint access...")

        test_paths = []

        if endpoints:
            for endpoint_def in endpoints:
                path = endpoint_def.get("path", "")
                method = endpoint_def.get("method", "GET")
                if method == "GET" and path:
                    test_paths.append(path)
            if test_paths:
                print(f"  [*] Testing {len(test_paths)} spec-discovered endpoints...")
            else:
                print("  [*] No spec found - probing known sensitive paths only...")

        if not test_paths:
            test_paths.extend(self.SENSITIVE_PATHS)

        test_paths.extend(self.HEALTH_PATHS)

        test_paths = list(dict.fromkeys(test_paths))

        skip_paths = {
            "/api/auth/login", "/auth/login", "/login", "/signin",
            "/api/auth/register", "/register", "/api/auth/token",
            "/api/health", "/health", "/api/status", "/status",
        }

        found_unauth = []

        for path in test_paths:
            if path.lower().rstrip("/") in {endpoint_def.lower() for endpoint_def in skip_paths}:
                continue

            http_resp = self.requester.get(path, token=None)

            if not self._is_real_api_response(http_resp):
                continue

            try:
                response_data = http_resp.json()
                sensitive = self._find_sensitive_fields(response_data)
            except Exception:
                sensitive = []

            found_unauth.append({
                "path": path,
                "status": http_resp.status_code,
                "sensitive_fields": sensitive,
                "response_size": len(http_resp.text),
                "content_type": http_resp.headers.get("Content-Type", ""),
            })
            print(f"  * No auth required: GET {path} -> {http_resp.status_code}")

        for endpoint_def in found_unauth:
            self.add_finding(
                title=f"Broken Auth  {endpoint_def['path']} returns data without authentication",
                severity="Critical",
                endpoint=endpoint_def["path"],
                method="GET",
                evidence={
                    "authentication_header": "ABSENT",
                    "response_status": endpoint_def["status"],
                    "content_type": endpoint_def["content_type"],
                    "expected": "401 Unauthorized",
                    "actual": f"{endpoint_def['status']} OK - JSON data returned without token",
                    "sensitive_fields_in_response": endpoint_def.get("sensitive_fields", []),
                    "response_size_bytes": endpoint_def.get("response_size", 0),
                    "note": "Confirmed real endpoint - not a guessed path",
                },
                description=(
                    f"Endpoint {endpoint_def['path']} returns data to unauthenticated requests. "
                    f"No Authorization header required. "
                    f"T-Mobile 2023 breach pattern: unauthenticated endpoints exposed "
                    f"37 million customer records."
                ),
                remediation=(
                    "Add authentication middleware to this endpoint. "
                    "Return HTTP 401 for all requests without a valid token."
                ),
            )
            self.print_finding(self.findings[-1])

        self._test_health_endpoint_leakage()

        if not found_unauth:
            print("  [+] All tested endpoints require authentication")

    def _test_health_endpoint_leakage(self):
        for path in self.HEALTH_PATHS:
            http_resp = self.requester.get(path, token=None)
            if not http_resp or http_resp.status_code != 200:
                continue
            try:
                response_data = http_resp.json()
                text = json.dumps(response_data).lower()
                secrets = ["password", "secret", "key", "database", "db_url",
                          "redis", "jwt_secret", "api_key", "token"]
                is_match = [record_item for record_item in secrets if record_item in text]
                if is_match:
                    self.add_finding(
                        title=f"Broken Auth / Misconfig  {path} exposes credentials without auth",
                        severity="Critical",
                        endpoint=path,
                        method="GET",
                        evidence={
                            "auth_required": False,
                            "sensitive_keywords_found": is_match,
                            "response_preview": str(response_data)[:300],
                            "expected": "Either 401 or {status: ok} only",
                            "actual": f"Credentials/config exposed: {is_match}",
                        },
                        description=f"Health endpoint {path} exposes internal credentials without authentication.",
                        remediation="Remove all sensitive data from health endpoints. Return only {status: ok}.",
                    )
                    self.print_finding(self.findings[-1])
            except Exception:
                continue

    def _find_sensitive_fields(self, response_data) -> list:
        keywords = ["password", "pin", "secret", "token", "key", "ssn",
                   "credit", "phone", "email", "address", "dob", "birth",
                   "account", "balance", "salary", "private"]
        is_match = []
        def search(obj, depth=0):
            if depth > 3:
                return
            if isinstance(obj, dict):
                for field_name in obj.keys():
                    if any(result_value in field_name.lower() for result_value in keywords):
                        is_match.append(field_name)
                    search(obj[field_name], depth + 1)
            elif isinstance(obj, list):
                for record_item in obj[:2]:
                    search(record_item, depth + 1)
        search(response_data)
        return list(set(is_match))

    def _analyse_jwt(self, token: str):
        print("  [*] Analysing JWT token structure...")
        try:
            path_segments = token.split(".")
            if len(path_segments) != 3:
                return

            def decode_b64(endpoint_def):
                endpoint_def += "=" * (4 - len(endpoint_def) % 4)
                return json.loads(base64.urlsafe_b64decode(endpoint_def))

            header = decode_b64(path_segments[0])
            attack_payload = decode_b64(path_segments[1])
            alg = header.get("alg", "")

            if alg.lower() == "none":
                self.add_finding(
                    title="Broken Auth - JWT uses 'none' algorithm",
                    severity="Critical",
                    endpoint=self.config.target.auth_endpoint,
                    method="POST",
                    evidence={"jwt_header": header, "algorithm": alg},
                    description="JWT signed with 'none' - no signature validation.",
                    remediation="Reject 'none' algorithm. Use RS256 or HS256.",
                )
                self.print_finding(self.findings[-1])

            if "exp" not in attack_payload:
                self.add_finding(
                    title="Broken Auth - JWT has no expiry claim",
                    severity="High",
                    endpoint=self.config.target.auth_endpoint,
                    method="POST",
                    evidence={"jwt_payload_keys": list(attack_payload.keys()), "missing": "exp"},
                    description="JWT tokens never expire - stolen tokens valid forever.",
                    remediation="Add exp claim. Set expiry to 15-60 minutes.",
                )
                self.print_finding(self.findings[-1])

            if "sub" not in attack_payload and "user_id" not in attack_payload and "id" not in attack_payload and "userId" not in attack_payload:
                self.add_finding(
                    title="Broken Auth - JWT missing subject claim",
                    severity="Medium",
                    endpoint=self.config.target.auth_endpoint,
                    method="POST",
                    evidence={"jwt_payload_keys": list(attack_payload.keys())},
                    description="JWT missing subject (sub) claim - user identity unclear.",
                    remediation="Include sub claim with user identifier.",
                )
                self.print_finding(self.findings[-1])

        except Exception as e:
            print(f"  [!] JWT analysis error: {e}")

    def _test_jwt_none_algorithm(self, token: str, endpoints=None):
        print("  [*] Testing JWT 'none' algorithm attack...")
        try:
            path_segments = token.split(".")
            if len(path_segments) != 3:
                return

            header_none = base64.urlsafe_b64encode(
                json.dumps({"alg": "none", "typ": "JWT"}).encode()
            ).rstrip(b"=").decode()
            none_token = f"{header_none}.{path_segments[1]}."

            test_paths = []
            if endpoints:
                test_paths = [endpoint_def.get("path","") for endpoint_def in endpoints
                             if endpoint_def.get("method","GET") == "GET"
                             and endpoint_def.get("path","") not in ["/", ""]][:5]

            if not test_paths:
                test_paths = [
                    "/api/v1/users", "/api/v1/me", "/api/me",
                    "/identity/api/v2/user/dashboard",
                    "/api/users", "/api/modules",
                ]

            for path in test_paths:
                http_resp = self.requester.get(path, token=none_token)
                if http_resp and http_resp.status_code == 200 and self._is_real_api_response(http_resp):
                    self.add_finding(
                        title="Broken Auth - JWT 'None' Algorithm Attack Successful",
                        severity="Critical",
                        endpoint=path,
                        method="GET",
                        evidence={
                            "attack": "JWT none algorithm",
                            "forged_token_prefix": header_none[:20] + "...",
                            "response_status": http_resp.status_code,
                            "expected": "401 Unauthorized",
                            "actual": f"{http_resp.status_code} OK - forged token accepted",
                        },
                        description="API accepts JWT with 'none' algorithm - signature bypassed.",
                        remediation="Whitelist allowed algorithms. Reject 'none'.",
                    )
                    self.print_finding(self.findings[-1])
                    return

        except Exception as e:
            print(f"  [!] JWT none test error: {e}")

    def _test_brute_force(self):
        print("  [*] Testing brute force protection on login endpoint...")
        auth_ep = self.config.target.auth_endpoint
        user_id = (self.config.target.user_a.email
                  if self.config.target.user_a else "test@test.com")
        role_val = (self.config.target.user_a.role
                   if self.config.target.user_a else "user")
        path_tpl = self.config.target.auth_body_template

        blocked = False
        for idx in range(10):
            try:
                body_template_text = path_tpl \
                    .replace("{email}", user_id) \
                    .replace("{username}", user_id) \
                    .replace("{password}", f"wrongpass{idx}") \
                    .replace("{role}", role_val)
                body = json.loads(body_template_text)
            except Exception:
                body = {"email": user_id, "password": f"wrongpass{idx}"}

            http_resp = self.requester.post(auth_ep, body=body)
            if http_resp and http_resp.status_code == 429:
                blocked = True
                print(f"  [+] Rate limiting triggered at attempt {idx+1}")
                break

        if not blocked:
            self.add_finding(
                title="Broken Auth - No brute force protection on login",
                severity="High",
                endpoint=auth_ep,
                method="POST",
                evidence={
                    "attempts_made": 10,
                    "blocked": False,
                    "expected": "429 Too Many Requests after ~5 failures",
                    "actual": "All 10 requests processed without throttling",
                },
                description="Login allows unlimited failed attempts - credential stuffing possible.",
                remediation="Rate limit: block after 5 failures per IP. Add exponential backoff.",
            )
            self.print_finding(self.findings[-1])

    def _test_user_enumeration(self):
        print("  [*] Testing for user enumeration via error messages...")
        auth_ep = self.config.target.auth_endpoint
        user_id = (self.config.target.user_a.email
                  if self.config.target.user_a else "test@test.com")
        role_val = (self.config.target.user_a.role
                   if self.config.target.user_a else "user")
        path_tpl = self.config.target.auth_body_template

        def make_body(uid, pwd):
            try:
                record_item = path_tpl \
                    .replace("{email}", uid).replace("{username}", uid) \
                    .replace("{password}", pwd).replace("{role}", role_val)
                return json.loads(record_item)
            except Exception:
                return {"email": uid, "password": pwd}

        api_response = self.requester.post(auth_ep, body=make_body("xyz_nonexistent_abc123", "WrongPass"))
        r2 = self.requester.post(auth_ep, body=make_body(user_id, "DefinitelyWrong999"))

        if api_response and r2:
            status_diff = api_response.status_code != r2.status_code
            msg1, msg2 = "", ""
            try:
                msg1 = str(api_response.json())[:100]
                msg2 = str(r2.json())[:100]
            except Exception:
                pass
            msg_diff = msg1 != msg2

            if status_diff or msg_diff:
                self.add_finding(
                    title="Broken Auth - User enumeration via different error messages",
                    severity="Medium",
                    endpoint=auth_ep,
                    method="POST",
                    evidence={
                        "nonexistent_status": api_response.status_code,
                        "nonexistent_response": msg1,
                        "valid_email_wrong_pass_status": r2.status_code,
                        "valid_email_wrong_pass_response": msg2,
                        "different_status_codes": status_diff,
                        "different_messages": msg_diff,
                    },
                    description="Login returns different responses for nonexistent vs wrong-password, enabling email enumeration.",
                    remediation="Return identical 401 for ALL login failures.",
                )
                self.print_finding(self.findings[-1])
