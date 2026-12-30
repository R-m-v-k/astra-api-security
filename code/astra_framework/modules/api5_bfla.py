from modules.base_module import BaseModule, Finding
from modules.generic_strategies import GenericStrategiesMixin
from typing import List


class BFLAModule(GenericStrategiesMixin, BaseModule):

    OWASP_ID = "API5:2023"
    OWASP_NAME = "Broken Function Level Authorization"

    CRAPI_ADMIN_ENDPOINTS = [
        ("GET",    "/identity/api/v2/admin/users/all",     "Get all users"),
        ("GET",    "/workshop/api/admin/mechanic",         "Get all mechanics"),
        ("DELETE", "/identity/api/v2/admin/videos/1",      "Delete any video"),
        ("GET",    "/workshop/api/admin/shop/products",    "Admin shop products"),
    ]

    CRAPI_ESCALATION_TESTS = [
        ("GET",  "/workshop/api/mechanic/mechanic_report", {"report_id": 1},
         "Access other users mechanic reports"),
        ("GET",  "/community/api/v2/community/posts/recent", None,
         "Community posts without restrictions"),
    ]

    CUSTOM_ADMIN_ENDPOINTS = [
        ("GET", "/admin/users", "Get all users (admin only)"),
    ]

    def run(self, endpoints=None) -> List[Finding]:
        print(f"\n   {self.OWASP_ID}  {self.OWASP_NAME} ")

        actor_token = self.auth.get_token("user_a")
        admin_token = self.auth.get_token("admin")

        if not actor_token:
            print("  [!] No user token - skipping BFLA")
            return self.findings

        target_type = self.config.target.target_type

        if target_type == "crapi":
            self._test_crapi_bfla(actor_token, admin_token, endpoints)
        elif target_type == "custom":
            self._test_custom_bfla(actor_token, admin_token, endpoints)

        self.generic_bfla(endpoints, actor_token, admin_token)

        if not self.findings:
            print("  [+] No BFLA vulnerabilities detected")

        return self.findings

    def _test_crapi_bfla(self, actor_token, admin_token, endpoints):
        already_tested = set()
        admin_eps = list(self.CRAPI_ADMIN_ENDPOINTS)

        if endpoints:
            for record_item in endpoints:
                if "admin" in record_item["path"].lower():
                    field_name = f"{record_item['method']}:{record_item['path']}"
                    if field_name not in already_tested:
                        admin_eps.append((record_item["method"], record_item["path"], record_item.get("summary", "")))

        print(f"  [*] Testing {len(admin_eps)} admin endpoints with regular user token...")

        for method, path, description in admin_eps:
            field_name = f"{method}:{path}"
            if field_name in already_tested:
                continue
            already_tested.add(field_name)

            actor_resp = self.requester.send(method, path, token=actor_token)
            admin_resp = self.requester.send(method, path, token=admin_token) if admin_token else None

            if actor_resp and actor_resp.status_code == 200:
                self.add_finding(
                    title=f"BFLA - Regular user accessed admin function",
                    severity="High",
                    endpoint=path,
                    method=method,
                    evidence={
                        "description": description,
                        "user_status": actor_resp.status_code,
                        "admin_status": admin_resp.status_code if admin_resp else "N/A",
                        "expected": "403 Forbidden",
                        "actual": f"{actor_resp.status_code} OK",
                        "response_preview": str(actor_resp.text)[:200],
                    },
                    description=f"Admin endpoint {path} accessible by regular users.",
                    remediation="Implement RBAC. Verify role before executing admin functions.",
                )
                self.print_finding(self.findings[-1])

        print("  [*] Testing function-level privilege escalation...")
        self._test_crapi_mechanic_function(actor_token, admin_token)

    def _test_crapi_mechanic_function(self, actor_token, admin_token):
        mechanic_endpoints = [
            ("GET",  "/workshop/api/mechanic/",           "Mechanic dashboard"),
            ("GET",  "/workshop/api/mechanic/mechanic_report", "All mechanic reports"),
            ("POST", "/workshop/api/mechanic/service_request", "Create service request"),
        ]

        for method, path, desc in mechanic_endpoints:
            params = {"report_id": 1} if "report" in path else None
            http_resp = self.requester.send(method, path, token=actor_token, params=params)

            if http_resp and http_resp.status_code == 200:
                admin_resp = self.requester.send(
                    method, path, token=admin_token, params=params
                ) if admin_token else None

                self.add_finding(
                    title=f"BFLA - Regular user accessed mechanic function: {path}",
                    severity="High",
                    endpoint=path,
                    method=method,
                    evidence={
                        "description": f"Regular user accessed mechanic-only: {desc}",
                        "user_status": http_resp.status_code,
                        "admin_status": admin_resp.status_code if admin_resp else "N/A",
                        "expected": "403 Forbidden - mechanic role required",
                        "actual": f"{http_resp.status_code} OK",
                        "response_preview": str(http_resp.text)[:200],
                    },
                    description=(
                        f"Mechanic endpoint {path} is accessible by regular users. "
                        "Function-level authorization is not enforced."
                    ),
                    remediation=(
                        "Implement role-based access control for mechanic endpoints. "
                        "Verify ROLE_MECHANIC or ROLE_ADMIN before processing requests."
                    ),
                )
                self.print_finding(self.findings[-1])
                return

    def _test_custom_bfla(self, actor_token, admin_token, endpoints):
        admin_eps = list(self.CUSTOM_ADMIN_ENDPOINTS)
        already_tested = set()

        if endpoints:
            for record_item in endpoints:
                if "admin" in record_item["path"].lower():
                    field_name = f"{record_item['method']}:{record_item['path']}"
                    if field_name not in already_tested:
                        admin_eps.append((record_item["method"], record_item["path"], record_item.get("summary", "")))

        print(f"  [*] Testing {len(admin_eps)} admin endpoints with user token...")

        for method, path, description in admin_eps:
            field_name = f"{method}:{path}"
            if field_name in already_tested:
                continue
            already_tested.add(field_name)

            actor_resp = self.requester.send(method, path, token=actor_token)
            admin_resp = self.requester.send(method, path, token=admin_token) if admin_token else None

            if actor_resp and actor_resp.status_code == 200:
                self.add_finding(
                    title=f"BFLA - Regular user accessed admin function: {path}",
                    severity="High",
                    endpoint=path,
                    method=method,
                    evidence={
                        "description": description,
                        "user_status": actor_resp.status_code,
                        "admin_status": admin_resp.status_code if admin_resp else "N/A",
                        "expected": "403 Forbidden",
                        "actual": f"{actor_resp.status_code} OK",
                        "response_preview": str(actor_resp.text)[:200],
                    },
                    description=f"Admin endpoint {path} accessible by regular users.",
                    remediation="Implement RBAC. Return 403 for insufficient privileges.",
                )
                self.print_finding(self.findings[-1])
