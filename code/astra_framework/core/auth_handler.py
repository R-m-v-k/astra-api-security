import json
import requests
import urllib3
from typing import Optional, Dict
urllib3.disable_warnings()


def build_token_header(token: str,
                       auth_header_field: str = "Authorization",
                       scheme_prefix: str = "Bearer") -> Dict[str, str]:
    
    if not token:
        return {}

    endpoint_def = (scheme_prefix or "").strip()
    if endpoint_def.lower() in ("", "none", "raw", "no", "-"):
        field_value = token
    else:
        field_value = f"{endpoint_def} {token}"
    return {auth_header_field: field_value}


class AuthHandler:

    def __init__(self, target_spec):
        self.config = target_spec
        self.token_a: Optional[str] = None
        self.token_b: Optional[str] = None
        self.token_c: Optional[str] = None
        self.token_admin: Optional[str] = None
        self.user_a_id: Optional[str] = None
        self.user_b_id: Optional[str] = None

    def _login(self, email: str, password: str, role: str = "") -> Optional[str]:
       
        url = self.config.base_url + self.config.auth_endpoint

   
        try:
            body_template_text = self.config.auth_body_template \
                .replace("{email}", email) \
                .replace("{username}", email) \
                .replace("{password}", password) \
                .replace("{role}", role or "")
            body = json.loads(body_template_text)
        except Exception:
            body = {"email": email, "password": password}

        try:
            http_resp = requests.post(
                url, json=body,
                headers={"Content-Type": "application/json"},
                timeout=getattr(self.config, "timeout", 10) or 10,
                verify=False,
            )
        except Exception as e:
            print(f"    [!] Login request failed: {e}")
            return None

        if http_resp.status_code not in [200, 201]:
            print(f"    [!] Login failed for {email}: HTTP {http_resp.status_code}")
            try:
                print(f"        Response: {http_resp.text[:150]}")
            except Exception:
                pass
            return None

    
        try:
            response_data = http_resp.json()
            token = self._extract_token(response_data)
            if token:
                return token
            print(f"    [!] Login OK but no token found in: {list(response_data.keys()) if isinstance(response_data, dict) else type(response_data)}")
        except Exception as e:
            print(f"    [!] Login response parse error: {e}")

        return None

    def _extract_token(self, response_data: dict) -> Optional[str]:
        
        if not isinstance(response_data, dict):
            return None

        # Try configured field first
        configured = self.config.token_field
        if configured and response_data.get(configured):
            return str(response_data[configured])

    
        common_fields = [
            "token", "access_token", "accessToken",
            "jwt", "JWT", "id_token", "idToken",
            "auth_token", "authToken", "bearer",
            "Authorization", "authorization",
            "sessionToken", "session_token",
        ]
        for field in common_fields:
            if response_data.get(field):
                return str(response_data[field])

        # Try nested data/result objects
        for wrapper in ["data", "result", "response", "auth"]:
            nested = response_data.get(wrapper)
            if isinstance(nested, dict):
                outcome = self._extract_token(nested)
                if outcome:
                    return outcome

        return None

    def _extract_user_id(self, email: str) -> Optional[str]:
        """Try to get user ID after login for BOLA testing."""
        url = self.config.base_url + self.config.auth_endpoint
        body_template_text = self.config.auth_body_template \
            .replace("{email}", email) \
            .replace("{password}", "")
        try:
            body = json.loads(body_template_text)
            # Get user password from config
            for user_key in ["user_a", "user_b", "user_c", "admin"]:
                record_item = getattr(self.config, user_key, None)
                if record_item and record_item.email == email:
                    body_template_text = self.config.auth_body_template \
                        .replace("{email}", email) \
                        .replace("{password}", record_item.password)
                    body = json.loads(body_template_text)
                    break

            http_resp = requests.post(
                url, json=body,
                headers={"Content-Type": "application/json"},
                timeout=10, verify=False,
            )
            if http_resp.status_code in [200, 201]:
                response_data = http_resp.json()
                for id_field_name in ["user_id", "userId", "id", "account_number", "sub"]:
                    if response_data.get(id_field_name):
                        return str(response_data[id_field_name])
        except Exception:
            pass
        return None

    def initialize_sessions(self) -> bool:
        print("  [*] Initialising multi-user sessions...")

        user_a = self.config.user_a
        user_b = self.config.user_b

        if not user_a or not user_b:
            print("  [!] Need user_a and user_b in config")
            return False

        print(f"  [*] Logging in as User A ({user_a.email})...")
        self.token_a = self._login(user_a.email, user_a.password, user_a.role or "")
        print(f"  [{'+'if self.token_a else '!'}] User A: {'authenticated' if self.token_a else 'FAILED'}")

        print(f"  [*] Logging in as User B ({user_b.email})...")
        self.token_b = self._login(user_b.email, user_b.password, user_b.role or "")
        print(f"  [{'+'if self.token_b else '!'}] User B: {'authenticated' if self.token_b else 'FAILED'}")

        if self.config.user_c:
            self.token_c = self._login(self.config.user_c.email, self.config.user_c.password, self.config.user_c.role or "")
            print(f"  [{'+'if self.token_c else '!'}] User C: {'authenticated' if self.token_c else 'FAILED'}")

        if self.config.admin:
            self.token_admin = self._login(self.config.admin.email, self.config.admin.password, self.config.admin.role or "")
            print(f"  [{'+'if self.token_admin else '!'}] Admin: {'authenticated' if self.token_admin else 'FAILED'}")

        if self.token_a and self.token_b:
            # Try to get user IDs for BOLA evidence
            self.user_a_id = self._extract_user_id(user_a.email)
            self.user_b_id = self._extract_user_id(user_b.email)
            print("  [+] Multi-user session manager ready\n")
            return True

        print("  [!] Authentication failed  check credentials in config.yaml")
        return False

    def get_token(self, account: str) -> Optional[str]:
        return {
            "user_a":    self.token_a,
            "user_b":    self.token_b,
            "user_c":    self.token_c,
            "admin":     self.token_admin,
        }.get(account)

    def get_auth_header(self, account: str) -> Dict:
        token = self.get_token(account)
        if not token:
            return {}
        auth_header_field = getattr(self.config, "token_header", "Authorization") or "Authorization"
        scheme_prefix = self.config.token_prefix if self.config.token_prefix is not None else "Bearer"
        return build_token_header(token, auth_header_field, scheme_prefix)

    def sessions_ready(self) -> bool:
        return bool(self.token_a and self.token_b)
