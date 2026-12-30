from modules.base_module import BaseModule, Finding
from core.differential_analyser import DifferentialAnalyser
from typing import List, Dict, Optional
import re
import json


class BOLAModule(BaseModule):

    OWASP_ID = "API1:2023"
    OWASP_NAME = "Broken Object Level Authorization"

    GENERIC_ID_PATHS = [
        "/api/v1/users/{id}",    "/api/v2/users/{id}",
        "/api/users/{id}",       "/users/{id}",
        "/api/v1/profile/{id}",  "/profile/{id}",
        "/api/v1/account/{id}",  "/account/{id}",
        "/api/v1/orders/{id}",   "/orders/{id}",
        "/api/v1/items/{id}",    "/items/{id}",
        "/api/v1/posts/{id}",    "/posts/{id}",
        "/api/v1/products/{id}", "/products/{id}",
        "/api/v1/vehicles/{id}", "/vehicles/{id}",
        "/api/v1/documents/{id}","/documents/{id}",
        "/api/v1/files/{id}",    "/files/{id}",
        "/api/v1/messages/{id}", "/messages/{id}",
        "/api/v1/customers/{id}","/customers/{id}",
        "/api/v1/records/{id}",  "/records/{id}",
    ]

    def run(self, endpoints=None) -> List[Finding]:
        print(f"\n   {self.OWASP_ID}  {self.OWASP_NAME} ")

        owner_token = self.auth.get_token("user_a")
        token_b = self.auth.get_token("user_b")

        if not owner_token or not token_b:
            print("  [!] BOLA requires User A + User B tokens - skipping")
            return self.findings

        target_type = self.config.target.target_type

        self._test_generic_bola(owner_token, token_b, endpoints)

        if target_type == "crapi":
            self._test_crapi_bola(owner_token, token_b)

        if not self.findings:
            print("  [+] No BOLA vulnerabilities detected")

        return self.findings

    def _test_generic_bola(self, owner_token: str, token_b: str, endpoints=None):
        print("  [*] Running generic BOLA tests...")
        analyser = DifferentialAnalyser()
        already_tested = set()

        id_endpoints = []

        if endpoints:
            for endpoint_def in endpoints:
                path = endpoint_def.get("path", "")
                method = endpoint_def.get("method", "GET")
                if method == "GET" and re.search(r'\{[^}]+\}', path):
                    id_endpoints.append(path)

        id_endpoints.extend(self.GENERIC_ID_PATHS)

        test_ids = self.config.scanning.bola_test_ids or [1, 2, 3, 4, 5]

        for path_template in id_endpoints[:20]:
            for test_id in test_ids[:3]:
                test_path = re.sub(r'\{[^}]+\}', str(test_id), path_template)

                if test_path in already_tested:
                    continue
                already_tested.add(test_path)

                owner_resp = self.requester.get(test_path, token=owner_token)
                if not owner_resp or owner_resp.status_code not in [200, 201]:
                    continue

                requester_resp = self.requester.get(test_path, token=token_b)
                if not requester_resp or requester_resp.status_code not in [200, 201]:
                    continue

                try:
                    data_a = owner_resp.json()
                    data_b = requester_resp.json()
                except Exception:
                    continue

                owner_profile = {
                    "email": self.config.target.user_a.email,
                    "id": str(test_id),
                }
                requester_profile = {
                    "email": self.config.target.user_b.email,
                }

                analysis = analyser.analyse(data_a, data_b, owner_profile, requester_profile)

                if analysis["bola_confirmed"] and analysis["confidence"] in ["Critical", "High"]:
                    self.add_finding(
                        title=f"BOLA - Cross-user data access via {test_path}",
                        severity="Critical",
                        endpoint=test_path,
                        method="GET",
                        evidence={
                            "path_template": path_template,
                            "test_id": test_id,
                            "user_a": self.config.target.user_a.email,
                            "user_b": self.config.target.user_b.email,
                            "token_used": "User B token",
                            "response_status": requester_resp.status_code,
                            "similarity_score": analysis["similarity_score"],
                            "ownership_mismatch": analysis["ownership_mismatch"],
                            "sensitive_fields_exposed": analysis["sensitive_fields_exposed"],
                            "differential_analysis": analysis["evidence"],
                            "expected": "403 Forbidden for User B",
                            "actual": f"{requester_resp.status_code} OK - data returned",
                        },
                        description=(
                            f"Endpoint {test_path} returns data to any authenticated user "
                            f"regardless of resource ownership. User B accessed an object "
                            f"belonging to User A without authorization check."
                        ),
                        remediation=(
                            "Implement object-level authorization. Before returning any "
                            "resource, verify: does the requesting user own this object? "
                            "Return HTTP 403 if ownership check fails."
                        ),
                        confidence=analysis["confidence"],
                    )
                    self.print_finding(self.findings[-1])
                    break

                elif analysis["similarity_score"] > 0.8 and requester_resp.status_code == 200:
                    self.add_finding(
                        title=f"BOLA (Potential) - Same data returned to different users at {test_path}",
                        severity="Medium",
                        endpoint=test_path,
                        method="GET",
                        evidence={
                            "path": test_path,
                            "similarity_score": analysis["similarity_score"],
                            "user_b_status": requester_resp.status_code,
                            "note": "High response similarity between users suggests no ownership enforcement",
                            "expected": "Different data or 403 per user",
                        },
                        description=f"Endpoint {test_path} may not enforce object-level authorization.",
                        remediation="Review ownership validation on this endpoint.",
                        confidence="Medium",
                    )
                    self.print_finding(self.findings[-1])

        self._test_create_and_replay(owner_token, token_b, endpoints)

    def _test_create_and_replay(self, owner_token: str, token_b: str, endpoints=None):
        if not endpoints:
            return

        create_endpoints = [
            endpoint_def for endpoint_def in endpoints
            if endpoint_def.get("method") == "POST"
            and not any(skip in endpoint_def.get("path","").lower()
                       for skip in ["login","auth","logout","token","password"])
        ]

        for endpoint_def in create_endpoints[:5]:
            path = endpoint_def.get("path", "")
            print(f"  [*] Testing create-and-replay BOLA on {path}...")

            resp_create = self.requester.post(
                path, body={"name": "astra_test", "title": "ASTRA Test",
                            "content": "Security test by ASTRA"},
                token=owner_token
            )

            if not resp_create or resp_create.status_code not in [200, 201]:
                continue

            resource_id = None
            try:
                response_data = resp_create.json()
                for id_field_name in ["id", "_id", "uuid", "ID", "postId",
                                  "orderId", "itemId", "resourceId"]:
                    if response_data.get(id_field_name):
                        resource_id = str(response_data[id_field_name])
                        break
            except Exception:
                continue

            if not resource_id:
                continue

            print(f"  [+] Created resource ID: {resource_id}")

            get_path = path.rstrip("/") + "/" + resource_id

            requester_resp = self.requester.get(get_path, token=token_b)

            if requester_resp and requester_resp.status_code == 200:
                self.add_finding(
                    title=f"BOLA - User A created resource accessible by User B at {get_path}",
                    severity="Critical",
                    endpoint=get_path,
                    method="GET",
                    evidence={
                        "create_endpoint": path,
                        "resource_id": resource_id,
                        "created_by": self.config.target.user_a.email,
                        "accessed_by": self.config.target.user_b.email,
                        "token_used": "User B token",
                        "response_status": requester_resp.status_code,
                        "expected": "403 Forbidden",
                        "actual": f"{requester_resp.status_code} OK",
                        "method": "Create-and-replay (Asemi 2023)",
                    },
                    description=(
                        f"User A created a resource at {path}. "
                        f"User B can access it using only the resource ID. "
                        f"No ownership validation is performed."
                    ),
                    remediation=(
                        "Validate that the requesting user owns the resource "
                        "before returning it. Use server-side ownership records, "
                        "not client-supplied user IDs."
                    ),
                )
                self.print_finding(self.findings[-1])


    def _test_crapi_bola(self, owner_token: str, token_b: str):
        print("  [*] Testing crAPI-specific BOLA patterns...")

        post_ref = self._create_crapi_post(owner_token)
        if post_ref:
            requester_resp = self.requester.get(
                f"/community/api/v2/community/posts/{post_ref}", token=token_b
            )
            if requester_resp and requester_resp.status_code == 200:
                self.add_finding(
                    title="BOLA - Cross-user community post access (crAPI)",
                    severity="Critical",
                    endpoint=f"/community/api/v2/community/posts/{post_ref}",
                    method="GET",
                    evidence={
                        "post_id": post_ref,
                        "owner": self.config.target.user_a.email,
                        "accessed_by": self.config.target.user_b.email,
                        "response_status": requester_resp.status_code,
                        "expected": "403 Forbidden",
                        "actual": f"{requester_resp.status_code} OK",
                    },
                    description="Any authenticated user can access any community post by ID.",
                    remediation="Validate post ownership before returning data.",
                )
                self.print_finding(self.findings[-1])

        self._test_crapi_vehicle_location(owner_token, token_b)
        self._test_crapi_videos(owner_token, token_b)
        self._test_crapi_reports(owner_token, token_b)

    def _create_crapi_post(self, owner_token: str) -> Optional[str]:
        vehicles_resp = self.requester.get("/identity/api/v2/vehicle/vehicles", token=owner_token)
        vehicle_uuid = None
        if vehicles_resp and vehicles_resp.status_code == 200:
            try:
                vehicle_list = vehicles_resp.json()
                if vehicle_list:
                    vehicle_uuid = vehicle_list[0].get("uuid") or str(vehicle_list[0].get("id", ""))
            except Exception:
                pass

        attack_payload = {"content": "ASTRA security test post"}
        if vehicle_uuid:
            attack_payload["vehicleId"] = vehicle_uuid

        http_resp = self.requester.post("/community/api/v2/community/posts",
                                   body=attack_payload, token=owner_token)
        if http_resp and http_resp.status_code in [200, 201]:
            try:
                response_data = http_resp.json()
                post_ref = str(response_data.get("id") or response_data.get("_id") or response_data.get("postId") or "")
                if post_ref:
                    print(f"  [+] Created post ID: {post_ref}")
                    return post_ref
            except Exception:
                pass
        return None

    def _test_crapi_vehicle_location(self, owner_token: str, token_b: str):
        print("  [*] Testing BOLA on vehicle locations...")
        vehicles_resp = self.requester.get("/identity/api/v2/vehicle/vehicles", token=owner_token)
        if not vehicles_resp or vehicles_resp.status_code != 200:
            return
        try:
            vehicle_list = vehicles_resp.json()
            if not vehicle_list:
                return
            vid = vehicle_list[0].get("uuid") or str(vehicle_list[0].get("id", ""))
            if not vid:
                return
            http_resp = self.requester.get(f"/identity/api/v2/vehicle/{vid}/location", token=token_b)
            if http_resp and http_resp.status_code == 200:
                self.add_finding(
                    title="BOLA - Cross-user vehicle location access",
                    severity="Critical",
                    endpoint=f"/identity/api/v2/vehicle/{vid}/location",
                    method="GET",
                    evidence={
                        "vehicle_id": vid,
                        "token_used": "User B token",
                        "response_status": http_resp.status_code,
                        "expected": "403 Forbidden",
                        "actual": f"{http_resp.status_code} OK",
                    },
                    description="Vehicle location accessible by any user with the vehicle ID.",
                    remediation="Verify vehicle ownership before returning location.",
                )
                self.print_finding(self.findings[-1])
        except Exception as e:
            print(f"  [!] Vehicle BOLA error: {e}")

    def _test_crapi_videos(self, owner_token: str, token_b: str):
        print("  [*] Testing BOLA on user profile videos...")
        owner_resp = self.requester.get("/identity/api/v2/user/dashboard", token=owner_token)
        resp_b_dash = self.requester.get("/identity/api/v2/user/dashboard", token=token_b)
        if not owner_resp or owner_resp.status_code != 200:
            return
        try:
            video_id_a = owner_resp.json().get("video_id")
            video_id_b = (resp_b_dash.json().get("video_id")
                         if resp_b_dash and resp_b_dash.status_code == 200 else None)
            if video_id_a and video_id_a != 0 and video_id_a != video_id_b:
                http_resp = self.requester.get(f"/identity/api/v2/user/videos/{video_id_a}", token=token_b)
                if http_resp and http_resp.status_code == 200:
                    self.add_finding(
                        title="BOLA - Cross-user profile video access",
                        severity="High",
                        endpoint=f"/identity/api/v2/user/videos/{video_id_a}",
                        method="GET",
                        evidence={"video_id": video_id_a, "token_used": "User B",
                                  "response_status": http_resp.status_code},
                        description="Profile video accessible by any user.",
                        remediation="Validate video ownership.",
                    )
                    self.print_finding(self.findings[-1])
        except Exception:
            pass

    def _test_crapi_reports(self, owner_token: str, token_b: str):
        print("  [*] Testing BOLA on mechanic reports...")
        user_b_email = self.config.target.user_b.email if self.config.target.user_b else ""
        for report_id in range(1, 6):
            http_resp = self.requester.get("/workshop/api/mechanic/mechanic_report",
                                     token=token_b, params={"report_id": report_id})
            if http_resp and http_resp.status_code == 200:
                try:
                    response_data = http_resp.json()
                    report_email = (response_data.get("mechanic", {}).get("email", "") or
                                   response_data.get("created_by", ""))
                    if report_email and report_email != user_b_email:
                        self.add_finding(
                            title="BOLA - Cross-user mechanic report access",
                            severity="High",
                            endpoint=f"/workshop/api/mechanic/mechanic_report?report_id={report_id}",
                            method="GET",
                            evidence={"report_id": report_id, "owner": report_email,
                                     "accessed_by": user_b_email},
                            description="Mechanic report accessible by any authenticated user.",
                            remediation="Validate report ownership.",
                        )
                        self.print_finding(self.findings[-1])
                        break
                except Exception:
                    continue
