from modules.base_module import BaseModule, Finding
from modules.generic_strategies import GenericStrategiesMixin
from typing import List


class SSRFModule(GenericStrategiesMixin, BaseModule):
    OWASP_ID = "API7:2023"
    OWASP_NAME = "Server Side Request Forgery"

    def run(self, endpoints=None) -> List[Finding]:
        print(f"\n   {self.OWASP_ID}  {self.OWASP_NAME} ")
        owner_token = self.auth.get_token("user_a")
        if not owner_token:
            print("  [!] No token available  skipping")
            return self.findings

        target_type = self.config.target.target_type

        if target_type == "crapi":
            self._test_crapi_ssrf(owner_token)
        elif target_type == "custom":
            self._test_custom_ssrf(owner_token)

        self.generic_ssrf(endpoints, owner_token)

        if not self.findings:
            print("  [+] No SSRF vulnerabilities detected")
        return self.findings

    def _test_crapi_ssrf(self, token: str):
      #crapi doc challng 11
        print("  [*] Testing SSRF on crAPI /workshop/api/merchant/contact_mechanic...")
        print("  [*] Method: mechanic_api field with external URL (Challenge 11)")

        
        vehicle_id = self._get_vehicle_id(token)
        if not vehicle_id:
            print("  [!] Could not get vehicle ID  SSRF test skipped")
            return

        ssrf_test_urls = [
            "https://www.google.com",
            "http://www.google.com",
            "https://google.com",
        ]

        for ssrf_url in ssrf_test_urls:
            print(f"  [*] Testing mechanic_api: {ssrf_url}")

            attack_payload = {
                "mechanic_code": "TRAC_JHN",
                "problem_details": "ASTRA SSRF security test",
                "vehicle_id": vehicle_id,
                "mechanic_api": ssrf_url,
            }

            http_resp = self.requester.post(
                "/workshop/api/merchant/contact_mechanic",
                body=attack_payload, token=token,
            )

            if not http_resp:
                print(f"  [!] No response for {ssrf_url}")
                continue

            print(f"  [*] Response status: {http_resp.status_code}")

            if http_resp.status_code == 200:
                response_body = http_resp.text.lower()

                
                google_indicators = [
                    "google", "doctype html", "<html", "<!doctype",
                    "www.google.com", "googleapis", "gstatic",
                ]

                found_indicators = [idx for idx in google_indicators if idx in response_body]

                if found_indicators:
                    self.add_finding(
                        title="SSRF  External HTTP response returned via mechanic_api field",
                        severity="Critical",
                        endpoint="/workshop/api/merchant/contact_mechanic",
                        method="POST",
                        evidence={
                            "ssrf_url": ssrf_url,
                            "field": "mechanic_api",
                            "response_status": http_resp.status_code,
                            "google_indicators_found": found_indicators,
                            "response_preview": http_resp.text[:500],
                            "proof": (
                                f"Google HTML content found in API response  "
                                f"server made outbound HTTP request to {ssrf_url} "
                                f"and returned the response"
                            ),
                            "attack_escalation": (
                                "Can be used to access: internal microservices, "
                                "AWS metadata at http://169.254.169.254/latest/meta-data/, "
                                "internal databases, admin panels not exposed externally"
                            ),
                        },
                        description=(
                            "The contact_mechanic endpoint accepts a mechanic_api URL "
                            "and makes a server-side HTTP request to it, returning "
                            "the full response content to the caller. "
                            "This allows an attacker to use the server as a proxy "
                            "to reach internal or external resources."
                        ),
                        remediation=(
                            "Validate mechanic_api against a strict allowlist of trusted domains. "
                            "Block all requests to internal IP ranges. "
                            "Never return the content of fetched URLs to the client. "
                            "Implement egress filtering on the server."
                        ),
                    )
                    self.print_finding(self.findings[-1])
                    return
                else:
                 
                    print(f"  [*] Got 200 but no Google indicators  checking for report_link...")
                    try:
                        response_data = http_resp.json()
                        if response_data.get("report_link") or response_data.get("mechanic_api"):
                            self.add_finding(
                                title="SSRF  Server processes user-supplied URLs in mechanic_api",
                                severity="Critical",
                                endpoint="/workshop/api/merchant/contact_mechanic",
                                method="POST",
                                evidence={
                                    "ssrf_url": ssrf_url,
                                    "field": "mechanic_api",
                                    "response_data": str(response_data)[:300],
                                    "note": "Server accepted and returned mechanic_api URL in response",
                                },
                                description="Server processes user-supplied URLs without validation.",
                                remediation="Validate mechanic_api against trusted allowlist.",
                            )
                            self.print_finding(self.findings[-1])
                            return
                    except Exception:
                        pass

    def _get_vehicle_id(self, token: str):
        
        http_resp = self.requester.get(
            "/identity/api/v2/vehicle/vehicles", token=token
        )
        if http_resp and http_resp.status_code == 200:
            try:
                vehicle_list = http_resp.json()
                if vehicle_list:
                    return str(vehicle_list[0].get("id", ""))
            except Exception:
                pass
        return None

    def _test_custom_ssrf(self, token: str):
        
        print("  [*] Testing SSRF on Custom API /vehicles/import...")

        base_url = self.config.target.base_url
        test_urls = [
            f"{base_url}/health",
            "http://localhost:9000/health",
            "http://127.0.0.1:9000/health",
            "https://www.google.com",
        ]

        for ssrf_url in test_urls:
            http_resp = self.requester.post(
                "/vehicles/import",
                body={"url": ssrf_url},
                token=token,
            )
            if http_resp and http_resp.status_code in [200, 201]:
                try:
                    response_data = http_resp.json()
                    fetched_status = response_data.get("status_code")
                    fetched_data = response_data.get("data", "")

                    if fetched_status is not None or fetched_data:
                        self.add_finding(
                            title="SSRF  Server fetches user-supplied URLs (vehicle import)",
                            severity="Critical",
                            endpoint="/vehicles/import",
                            method="POST",
                            evidence={
                                "ssrf_url": ssrf_url,
                                "url_field": "url",
                                "response_status": http_resp.status_code,
                                "fetched_url_status": fetched_status,
                                "fetched_data_preview": str(fetched_data)[:300],
                                "proof": (
                                    "Server returned status_code and data from "
                                    "the fetched URL  confirming outbound request was made"
                                ),
                            },
                            description=(
                                "Vehicle import endpoint fetches any user-supplied URL "
                                "without validation and returns the response."
                            ),
                            remediation=(
                                "Whitelist allowed domains. "
                                "Block private IP ranges: 127.x, 10.x, 169.254.x. "
                                "Never return content from fetched URLs to client."
                            ),
                        )
                        self.print_finding(self.findings[-1])
                        return
                except Exception:
                    pass
