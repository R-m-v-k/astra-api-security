from modules.base_module import BaseModule, Finding
from typing import List


class BOPLAModule(BaseModule):

    OWASP_ID = "API3:2023"
    OWASP_NAME = "Broken Object Property Level Authorization"

    SENSITIVE_FIELDS = [
        "role", "admin", "is_admin", "balance", "credit",
        "credit_card", "password", "internal_cost",
        "maintenance_notes", "available_credit",
    ]


    def _safe_json(self, http_resp):
        if not http_resp:
            return None
        try:
            if not http_resp.text or len(http_resp.text.strip()) == 0:
                return None
            api_response = http_resp.headers.get("Content-Type","")
            if "text/html" in api_response:
                return None
            return http_resp.json()
        except Exception:
            return None

    def run(self, endpoints=None) -> List[Finding]:
        print(f"\n   {self.OWASP_ID}  {self.OWASP_NAME} ")

        owner_token = self.auth.get_token("user_a")
        if not owner_token:
            print("  [!] No token available - skipping")
            return self.findings

        target_type = self.config.target.target_type

        self._test_generic_exposure(owner_token, endpoints)
        self._test_generic_mass_assignment(owner_token, endpoints)

        if target_type == "crapi":
            self._test_crapi_mass_assignment(owner_token)
            self._test_crapi_excessive_exposure(owner_token)

        if not self.findings:
            print("  [+] No BOPLA vulnerabilities detected")

        return self.findings

    def _test_generic_exposure(self, token: str, endpoints=None):
        print("  [*] Testing for excessive data exposure...")

        check_paths = []
        if endpoints:
            check_paths = [endpoint_def.get("path","") for endpoint_def in endpoints
                          if endpoint_def.get("method","GET") == "GET"
                          and "{" not in endpoint_def.get("path","")
                          and endpoint_def.get("path","") not in ["", "/"]][:10]

        if not check_paths:
            check_paths = [
                "/api/v1/me", "/api/me", "/api/v1/profile",
                "/api/v1/users", "/api/users",
                "/api/modules", "/api/v1/modules",
                "/api/v1/dashboard",
                "/identity/api/v2/user/dashboard",
            ]

        sensitive_terms = [
            "password", "hash", "salt", "secret", "internal",
            "credit_score", "pin", "ssn", "account_number",
            "private_key", "api_key", "jwt_secret",
        ]

        for path in check_paths:
            http_resp = self.requester.get(path, token=token)
            response_data = self._safe_json(http_resp)
            if not response_data:
                continue

            data_str = str(response_data).lower()
            is_match = [field_name for field_name in sensitive_terms if field_name in data_str]

            if is_match:
                self.add_finding(
                    title=f"Excessive Exposure  {path} returns sensitive fields",
                    severity="High",
                    endpoint=path,
                    method="GET",
                    evidence={
                        "sensitive_fields_found": is_match,
                        "all_keys": list(response_data.keys()) if isinstance(response_data, dict) else "list",
                        "note": "Fields present in response that should never be exposed via API",
                    },
                    description=(
                        f"Endpoint {path} returns sensitive internal fields: "
                        f"{', '.join(is_match)}. These should never be exposed in API responses."
                    ),
                    remediation=(
                        "Define explicit response allowlists. "
                        "Strip sensitive fields before returning data. "
                        "Use separate DTOs for internal vs external representations."
                    ),
                )
                self.print_finding(self.findings[-1])

    def _test_generic_mass_assignment(self, token: str, endpoints=None):
        print("  [*] Testing for mass assignment vulnerabilities...")

        update_endpoints = []
        if endpoints:
            update_endpoints = [endpoint_def for endpoint_def in endpoints
                               if endpoint_def.get("method","") in ["PUT","PATCH"]
                               and "auth" not in endpoint_def.get("path","").lower()
                               and "login" not in endpoint_def.get("path","").lower()][:5]

        if not update_endpoints:
            update_endpoints = [
                {"path": "/api/v1/me", "method": "PUT"},
                {"path": "/api/me", "method": "PUT"},
                {"path": "/api/v1/profile", "method": "PUT"},
                {"path": "/api/auth/me", "method": "PUT"},
            ]

        privilege_payload = {
            "role": "admin",
            "isAdmin": True,
            "admin": True,
            "balance": 99999.99,
            "credits": 99999,
            "verified": True,
            "approved": True,
        }

        for endpoint_def in update_endpoints:
            path = endpoint_def.get("path","") if isinstance(endpoint_def, dict) else endpoint_def
            method = endpoint_def.get("method","PUT") if isinstance(endpoint_def, dict) else "PUT"

            http_resp = self.requester.send(method, path, body=privilege_payload, token=token)
            response_data = self._safe_json(http_resp)
            if not response_data or http_resp.status_code not in [200, 201]:
                continue

            accepted = []
            data_str = str(response_data).lower()
            for field in ["role", "isadmin", "admin", "balance", "verified"]:
                if field in data_str and (
                    '"admin"' in data_str or
                    "99999" in data_str or
                    '"true"' in data_str
                ):
                    accepted.append(field)

            if accepted:
                self.add_finding(
                    title=f"Mass Assignment - Privileged fields accepted at {path}",
                    severity="Critical",
                    endpoint=path,
                    method=method,
                    evidence={
                        "payload_sent": privilege_payload,
                        "fields_possibly_accepted": accepted,
                        "response_status": http_resp.status_code,
                        "response_preview": str(response_data)[:200],
                    },
                    description=(
                        f"Update endpoint {path} may accept privileged fields "
                        f"(role, admin, balance) - enabling privilege escalation."
                    ),
                    remediation=(
                        "Whitelist only allowed fields. "
                        "Never allow role/admin/balance via user-facing update endpoints."
                    ),
                )
                self.print_finding(self.findings[-1])

    def _test_crapi_mass_assignment(self, token: str):
        print("  [*] Testing mass assignment on crAPI...")

        dash = self.requester.get("/identity/api/v2/user/dashboard", token=token)
        if not dash or dash.status_code != 200:
            return

        video_id = dash.json().get("video_id", 0)
        if not video_id:
            return

        attack_payload = {
            "video_name": "test_video",
            "conversion_params": "; ls -la",
            "user_id": 1,
        }

        http_resp = self.requester.put(
            f"/identity/api/v2/user/videos/{video_id}",
            body=attack_payload,
            token=token,
        )

        if http_resp and http_resp.status_code == 200:
            try:
                resp_data = http_resp.json()
                if resp_data is None: return
            except Exception: return
            if "conversion_params" in str(resp_data) or "user_id" in str(resp_data):
                self.add_finding(
                    title="Mass Assignment - Video update accepts extra fields",
                    severity="High",
                    endpoint=f"/identity/api/v2/user/videos/{video_id}",
                    method="PUT",
                    evidence={
                        "payload_sent": attack_payload,
                        "response_status": http_resp.status_code,
                        "response_preview": str(resp_data)[:300],
                        "extra_fields_accepted": True,
                    },
                    description=(
                        "Video update endpoint accepts additional fields beyond "
                        "video_name, including potentially dangerous conversion_params."
                    ),
                    remediation=(
                        "Implement strict input validation. Only accept whitelisted "
                        "fields. Reject any unexpected properties in the request body."
                    ),
                )
                self.print_finding(self.findings[-1])

    def _test_crapi_excessive_exposure(self, token: str):
        print("  [*] Testing excessive data exposure on crAPI...")

        http_resp = self.requester.get("/identity/api/v2/user/dashboard", token=token)
        if not http_resp or http_resp.status_code != 200:
            return

        response_data = self._safe_json(http_resp)


        if response_data is None:


            return
        exposed = [finding_rec for finding_rec in self.SENSITIVE_FIELDS if finding_rec in response_data]

        if "available_credit" in response_data and "video_id" in response_data:
            self.add_finding(
                title="Excessive Data Exposure - Dashboard reveals internal fields",
                severity="Medium",
                endpoint="/identity/api/v2/user/dashboard",
                method="GET",
                evidence={
                    "exposed_fields": list(response_data.keys()),
                    "sensitive_fields_found": exposed,
                    "response_preview": str(response_data)[:300],
                },
                description=(
                    "Dashboard endpoint returns more data than necessary, "
                    "including internal fields like video_id and available_credit "
                    "that may expose business logic."
                ),
                remediation=(
                    "Return only fields required by the client. "
                    "Use response filtering/serialization to strip internal fields."
                ),
                confidence="Medium",
            )
            self.print_finding(self.findings[-1])

    def _test_custom_mass_assignment(self, token: str):
        print("  [*] Testing mass assignment on Custom API...")

        attack_payload = {
            "name": "Alice Updated",
            "role": "admin",
            "balance": 99999.0,
            "credit_card": "0000000000000000",
        }

        http_resp = self.requester.put("/users/1", body=attack_payload, token=token)

        if http_resp and http_resp.status_code == 200:
            response_data = self._safe_json(http_resp)

            if response_data is None:

                return
            user_data = response_data.get("user", {})

            if user_data.get("role") == "admin" or user_data.get("balance") == 99999.0:
                self.requester.put("/users/1",
                    body={"role": "user", "balance": 500.0},
                    token=token)
                self.add_finding(
                    title="Mass Assignment - User role/balance modified via API",
                    severity="Critical",
                    endpoint="/users/1",
                    method="PUT",
                    evidence={
                        "payload_sent": attack_payload,
                        "response_status": http_resp.status_code,
                        "role_changed": user_data.get("role") == "admin",
                        "balance_changed": user_data.get("balance") == 99999.0,
                        "response_data": user_data,
                    },
                    description=(
                        "User update endpoint accepts privileged fields (role, balance) "
                        "without authorization checks, allowing privilege escalation."
                    ),
                    remediation=(
                        "Whitelist only updateable fields (name, phone). "
                        "Never allow role or balance to be set via user-facing endpoints."
                    ),
                )
                self.print_finding(self.findings[-1])

    def _test_custom_excessive_exposure(self, token: str):
        print("  [*] Testing excessive data exposure on Custom API...")

        http_resp = self.requester.get("/vehicles/1", token=token)
        if not http_resp or http_resp.status_code != 200:
            return

        response_data = self._safe_json(http_resp)


        if response_data is None:


            return
        sensitive_exposed = [finding_rec for finding_rec in ["internal_cost", "maintenance_notes"] if finding_rec in response_data]

        if sensitive_exposed:
            self.add_finding(
                title="Excessive Data Exposure - Internal vehicle fields exposed",
                severity="High",
                endpoint="/vehicles/1",
                method="GET",
                evidence={
                    "sensitive_fields_exposed": sensitive_exposed,
                    "response_data": response_data,
                },
                description=(
                    "Vehicle endpoint returns sensitive internal fields "
                    "(internal_cost, maintenance_notes) that should never "
                    "be visible to end users."
                ),
                remediation=(
                    "Filter API responses to exclude internal fields. "
                    "Use separate DTOs for internal and external representations."
                ),
            )
            self.print_finding(self.findings[-1])
