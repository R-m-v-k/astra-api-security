import yaml
import os
from dataclasses import dataclass, field
from typing import Optional, List, Dict


@dataclass
class UserConfig:
    email: str
    password: str
    role: str
    vin: Optional[str] = None


@dataclass
class TargetConfig:
    base_url: str
    auth_endpoint: str
    auth_body_template: str
    token_field: str
    token_prefix: str
    target_type: str
    openapi_paths: List[str]
    token_header: str = "Authorization"
    endpoints_file: Optional[str] = None
    user_a: Optional[UserConfig] = None
    user_b: Optional[UserConfig] = None
    user_c: Optional[UserConfig] = None
    admin:  Optional[UserConfig] = None


@dataclass
class ScanConfig:
    timeout: int = 10
    retry_attempts: int = 3
    rate_limit_delay: float = 0.5
    max_concurrent_requests: int = 5
    rate_limit_test_count: int = 50
    bola_test_ids: List[int] = field(default_factory=lambda: [1,2,3,4,5])
    ssrf_payloads: List[str] = field(default_factory=list)


@dataclass
class FrameworkConfig:
    target: TargetConfig
    scanning: ScanConfig
    output_dir: str = "./reports"
    target_name: str = ""


def load_config(config_file: str, target_name: str) -> FrameworkConfig:
    if not os.path.exists(config_file):
        raise FileNotFoundError(f"Config file not found: {config_file}")

    with open(config_file, "r") as finding_rec:
        raw_text = yaml.safe_load(finding_rec)

    target_list = raw_text.get("targets", {})
    if target_name not in target_list:
        available = list(target_list.keys())
        raise ValueError(
            f"Target '{target_name}' not found in config.\n"
            f"Available targets: {available}\n"
            f"Add a new target block to config.yaml to scan any API."
        )

    record_item = target_list[target_name]
    account_list = record_item.get("users", {})

    def build_user(field_name):
        record_item = account_list.get(field_name)
        if not record_item:
            return None
       
        principal = record_item.get("email") or record_item.get("username")
        if principal is None:
            raise ValueError(
                f"User '{field_name}' must define either 'email' or 'username' in config.yaml"
            )
        return UserConfig(
            email=principal,
            password=record_item["password"],
            role=record_item.get("role", "user"),
            vin=record_item.get("vin"),
        )

    target_spec = TargetConfig(
        base_url=record_item["base_url"].rstrip("/"),
        auth_endpoint=record_item["auth_endpoint"],
        auth_body_template=record_item.get(
            "auth_body_template",
            '{"email": "{email}", "password": "{password}"}'
        ),
        token_field=record_item.get("token_field", "token"),
        token_prefix=record_item.get("token_prefix", "Bearer"),
        token_header=record_item.get("token_header", "Authorization"),
        endpoints_file=record_item.get("endpoints_file"),
        target_type=record_item.get("type", "generic"),
        openapi_paths=record_item.get("openapi_paths", [
            "/openapi.json", "/api-docs", "/swagger.json",
            "/docs/openapi.json", "/api/openapi.json",
        ]),
        user_a=build_user("user_a"),
        user_b=build_user("user_b"),
        user_c=build_user("user_c"),
        admin=build_user("admin"),
    )

    record_item = raw_text.get("scanning", {})
    scan_settings = ScanConfig(
        timeout=record_item.get("timeout", 10),
        retry_attempts=record_item.get("retry_attempts", 3),
        rate_limit_delay=record_item.get("rate_limit_delay", 0.5),
        max_concurrent_requests=record_item.get("max_concurrent_requests", 5),
        rate_limit_test_count=record_item.get("rate_limit_test_count", 50),
        bola_test_ids=record_item.get("bola_test_ids", [1,2,3,4,5]),
        ssrf_payloads=record_item.get("ssrf_payloads", [
            "https://www.google.com",
            "http://169.254.169.254/latest/meta-data/",
            "http://localhost:80",
            "http://127.0.0.1:22",
        ]),
    )

    output_dir = raw_text.get("reporting", {}).get("output_dir", "./reports")

    return FrameworkConfig(
        target=target_spec,
        scanning=scan_settings,
        output_dir=output_dir,
        target_name=target_name,
    )


def build_config_from_args(
    url: str,
    auth_endpoint: str,
    email_a: str, pass_a: str,
    email_b: str, pass_b: str,
    email_admin: str = None, pass_admin: str = None,
    token_field: str = "token",
    token_prefix: str = "Bearer",
    token_header: str = "Authorization",
    auth_body_template: str = None,
) -> FrameworkConfig:
   
    if not auth_body_template:
        auth_body_template = '{"email": "{email}", "password": "{password}"}'

    target_spec = TargetConfig(
        base_url=url.rstrip("/"),
        auth_endpoint=auth_endpoint,
        auth_body_template=auth_body_template,
        token_field=token_field,
        token_prefix=token_prefix,
        token_header=token_header,
        target_type="generic",
        openapi_paths=[
            "/openapi.json", "/api-docs", "/swagger.json",
            "/docs/openapi.json", "/api/openapi.json",
            "/api/v1/openapi.json",
        ],
        user_a=UserConfig(email=email_a, password=pass_a, role="user"),
        user_b=UserConfig(email=email_b, password=pass_b, role="user"),
        admin=UserConfig(email=email_admin, password=pass_admin, role="admin")
            if email_admin and pass_admin else None,
    )

    scan_settings = ScanConfig(
        bola_test_ids=[1,2,3,4,5],
        ssrf_payloads=[
            "https://www.google.com",
            "http://169.254.169.254/latest/meta-data/",
            "http://localhost:80",
            "http://127.0.0.1:22",
        ],
    )

    return FrameworkConfig(
        target=target_spec,
        scanning=scan_settings,
        output_dir="./reports",
        target_name="custom",
    )
