import requests
import json
from typing import List, Dict, Optional

# Common paths to check
OPENAPI_PATHS = [
    "/openapi.json",
    "/api-docs",
    "/api/docs",
    "/swagger.json",
    "/swagger/v1/swagger.json",
    "/docs/openapi.json",
    "/v1/api-docs",
    "/v2/api-docs",
    "/api/openapi.json",
]


VERSION_PREFIXES = [
    "/api/v1", "/api/v2", "/api/v3",
    "/v1", "/v2", "/v3",
    "/api",
]


COMMON_ENDPOINTS = [
    "/users", "/user", "/profile", "/me",
    "/admin", "/admin/users", "/admin/dashboard",
    "/vehicles", "/vehicle",
    "/rentals", "/orders", "/items",
    "/health", "/status", "/debug", "/info",
    "/login", "/auth/login", "/signin",
    "/posts", "/community",
    "/payments", "/billing",
    "/videos", "/files", "/uploads",
]


def _is_json(text):
    """Check if text is valid JSON with content."""
    if not text or len(text.strip()) < 2:
        return False
    record_item = text.strip()
    return (record_item.startswith("{") or record_item.startswith("[")) and len(record_item) > 5


class EndpointDiscovery:
   

    def __init__(self, base_url: str, token: Optional[str] = None, timeout: int = 10,
                 openapi_paths: list = None,
                 token_header: str = "Authorization", token_prefix: str = "Bearer",
                 endpoints_file: Optional[str] = None):
        self.base_url = base_url.rstrip("/")
        self.custom_openapi_paths = openapi_paths or []
        self.token = token
        self.timeout = timeout
        self.token_header = token_header or "Authorization"
        self.token_prefix = token_prefix if token_prefix is not None else "Bearer"
        self.endpoints_file = endpoints_file
        self.endpoints: List[Dict] = []
        self.spec_found = False

    def _auth(self, token):
        from core.auth_handler import build_token_header
        return build_token_header(token, self.token_header, self.token_prefix)

    def _headers(self):
        field_name = {"Content-Type": "application/json"}
        if self.token:
            field_name.update(self._auth(self.token))
        return field_name

    def _get(self, path: str) -> Optional[requests.Response]:
        try:
            url = self.base_url + path
            return requests.get(
                url,
                headers=self._headers(),
                timeout=self.timeout,
                verify=False,
            )
        except Exception:
            return None

    def discover_from_spec(self) -> List[Dict]:
        
        print("  [*] Checking for OpenAPI/Swagger specification...")

        for path in OPENAPI_PATHS:
            http_resp = self._get(path)
            if http_resp and http_resp.status_code == 200:
                try:
                    spec = http_resp.json()
                    if "paths" in spec:
                        print(f"  [+] OpenAPI spec found at: {path}")
                        self.spec_found = True
                        return self._parse_openapi_spec(spec)
                except Exception:
                    continue

        print("  [!] No OpenAPI spec found  falling back to endpoint probing")
        return []

    def _parse_openapi_spec(self, spec: Dict) -> List[Dict]:
       
        endpoints = []
        paths = spec.get("paths", {})

        for path, methods in paths.items():
            for method, details in methods.items():
                if method.lower() in ["get", "post", "put", "delete", "patch"]:
                    # Extract parameters
                    params = details.get("parameters", [])
                    path_params = [
                        endpoint_def["name"] for endpoint_def in params
                        if endpoint_def.get("in") == "path"
                    ]

                    
                    security = details.get("security", spec.get("security", []))
                    requires_auth = len(security) > 0 if security is not None else True

                   
                    tags = details.get("tags", [])

                    endpoints.append({
                        "path": path,
                        "method": method.upper(),
                        "operation_id": details.get("operationId", ""),
                        "summary": details.get("summary", ""),
                        "tags": tags,
                        "path_params": path_params,
                        "requires_auth": requires_auth,
                        "has_id_param": any(
                            any(id_word in endpoint_def.lower() for id_word in ["id", "uuid", "vid", "key"])
                            for endpoint_def in path_params
                        ),
                    })

        print(f"  [+] Discovered {len(endpoints)} endpoints from spec")
        return endpoints

    def discover_by_probing(self, token: Optional[str] = None) -> List[Dict]:
        
        print("  [*] Probing common API endpoints...")
        is_match = []
        probe_token = token or self.token

        headers = {"Content-Type": "application/json"}
        if probe_token:
            headers.update(self._auth(probe_token))

        for scheme_prefix in [""] + VERSION_PREFIXES:
            for suffix in COMMON_ENDPOINTS:
                path = scheme_prefix + suffix
                try:
                    url = self.base_url + path
                    http_resp = requests.get(
                        url, headers=headers,
                        timeout=5, verify=False
                    )
                    
                    if http_resp.status_code in [404, 405, 502, 503]:
                        continue

                    result_value = http_resp.headers.get("Content-Type", "").lower()

                   
                    if http_resp.status_code == 200 and "text/html" in result_value:
                        continue

                    # Accept: 401 (auth required), 403 (forbidden), or 200+JSON
                    is_real = (
                        http_resp.status_code in [401, 403] or
                        (http_resp.status_code == 200 and "application/json" in result_value) or
                        (http_resp.status_code == 200 and _is_json(http_resp.text))
                    )

                    if is_real:
                        is_match.append({
                            "path": path,
                            "method": "GET",
                            "status_code": http_resp.status_code,
                            "requires_auth": http_resp.status_code == 401,
                            "has_id_param": False,
                            "summary": f"Discovered via probing (HTTP {http_resp.status_code})",
                        })
                except Exception:
                    continue

        print(f"  [+] Probing found {len(is_match)} accessible endpoints")
        return is_match

    def get_endpoints_by_tag(self, tag_keyword: str) -> List[Dict]:
        """Filter endpoints by tag keyword."""
        return [
            record_item for record_item in self.endpoints
            if any(tag_keyword.lower() in record_item.lower() for record_item in record_item.get("tags", []))
        ]

    def get_endpoints_with_id_params(self) -> List[Dict]:
        """Returns endpoints that have ID parameters  BOLA candidates."""
        return [record_item for record_item in self.endpoints if record_item.get("has_id_param")]

    def get_admin_endpoints(self) -> List[Dict]:
        """Returns endpoints that appear to be admin-only  BFLA candidates."""
        return [
            record_item for record_item in self.endpoints
            if "admin" in record_item["path"].lower() or
               any("admin" in record_item.lower() for record_item in record_item.get("tags", []))
        ]

    def run(self, token: Optional[str] = None) -> List[Dict]:
        print("\n   ENDPOINT DISCOVERY ")
        if token:
            self.token = token

        from core.endpoint_loader import merge_endpoints

        user_endpoints = []
        if self.endpoints_file:
            try:
                from core.endpoint_loader import load_endpoints_file
                user_endpoints = load_endpoints_file(self.endpoints_file)
                print(f"  [+] Loaded {len(user_endpoints)} endpoint(s) from file: "
                      f"{self.endpoints_file}")
            except (FileNotFoundError, ValueError) as e:
                print(f"  [!] Could not read endpoints file  {e}")
                print("  [!] Continuing with spec/probing only.")

        
        spec_endpoints = self.discover_from_spec()

        
        probe_endpoints = []
        if user_endpoints or spec_endpoints:
            
            probe_endpoints = self.discover_by_probing(token)
        else:
            print("  [!] No spec and no endpoints file  probing common paths.")
            probe_endpoints = self.discover_by_probing(token)

       
        self.endpoints = merge_endpoints(user_endpoints, spec_endpoints, probe_endpoints)

        src_bits = []
        if user_endpoints: src_bits.append(f"{len(user_endpoints)} from file")
        if spec_endpoints: src_bits.append(f"{len(spec_endpoints)} from spec")
        if probe_endpoints: src_bits.append(f"{len(probe_endpoints)} from probing")
        print(f"  [+] Total unique endpoints to test: {len(self.endpoints)}"
              + (f"  ({', '.join(src_bits)})" if src_bits else ""))

        return self.endpoints
