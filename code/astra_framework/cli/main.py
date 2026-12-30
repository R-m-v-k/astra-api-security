import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import argparse
import datetime
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def print_banner():
    lines = [
        "Automated Security Testing and Reporting for APIs",
        "OWASP API Security Top 10 (2023)"
        "Generalised-Works on ANY REST API",
    ]
    width = max(len(l) for l in lines) + 4
    try:
        banner = (
            "\n┌" + "─" * width + "┐\n"
            + "\n".join(f"│  {line.ljust(width - 4)}  │" for line in lines)
            + "\n└" + "─" * width + "┘\n"
        )
        print(banner)
    except UnicodeEncodeError:
        banner = (
            "\n+" + "-" * width + "+\n"
            + "\n".join(f"|  {line.ljust(width - 4)}  |" for line in lines)
            + "\n+" + "-" * width + "+\n"
        )
        print(banner)


def parse_args():
    parser = argparse.ArgumentParser(
        description="ASTRA Generalised OWASP API Top 10 VAPT Framework",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
EXAMPLES:

  Scan a named target from config.yaml:
    python cli/main.py --target crapi
    python cli/main.py --target tmobile_replica

  Scan ANY API by URL (no config.yaml needed):
    python cli/main.py \\
      --url http://localhost:8080 \\
      --auth-endpoint /api/auth/login \\
      --user-a alice@test.com --pass-a Pass@123 \\
      --user-b bob@test.com   --pass-b Pass@123

  Run specific modules only:
    python cli/main.py --target crapi --modules api1 api2 api5

 
    
        """
    )

    #  Target selection (two modes) 
    target_group = parser.add_mutually_exclusive_group(required=True)
    target_group.add_argument(
        "--target", "-t",
        help="Named target from config.yaml (e.g. crapi, tmobile_replica)"
    )
    target_group.add_argument(
        "--url", "-u",
        help="Direct URL of ANY API to scan (e.g. https://api.example.com)"
    )

    #  Direct URL mode options 
    parser.add_argument("--auth-endpoint",  default="/api/auth/login",
                        help="Login endpoint (default: /api/auth/login)")
    parser.add_argument("--user-a",         help="User A email")
    parser.add_argument("--pass-a",         help="User A password")
    parser.add_argument("--user-b",         help="User B email")
    parser.add_argument("--pass-b",         help="User B password")
    parser.add_argument("--admin-email",    help="Admin email (optional)")
    parser.add_argument("--admin-pass",     help="Admin password (optional)")
    parser.add_argument("--token-field",    default="token",
                        help="Token field name in login response (default: token)")
    parser.add_argument("--token-header",   default="Authorization",
                        help="HTTP header the target reads the token from "
                             "(default Authorization; e.g. token, x-access-token)")
    parser.add_argument("--token-prefix",   default="Bearer",
                        help="Auth header prefix (default: Bearer)")
    parser.add_argument("--auth-body",      default=None,
                        help='Custom auth body template e.g. \'{"username":"{email}","password":"{password}"}\'')
    parser.add_argument("--endpoints-file", "-e", default=None,
                        help="Path to a file listing the target's real routes when no "
                             "OpenAPI spec is served. Accepts a plain-text list (one "
                             "route per line, optionally 'METHOD /path id_param'), a JSON "
                             "list of paths or objects, or a Postman v2.1 collection export. "
                             "Merged with any served spec and light probing.")

    parser.add_argument("--config", "-c",   default="config.yaml",
                        help="Config file path (default: config.yaml)")
    parser.add_argument("--output", "-o",   default="./reports",
                        help="Output directory (default: ./reports)")
    parser.add_argument(
        "--modules", "-m",
        nargs="+",
        choices=["api1","api2","api3","api4","api5","api6","api7","api8","api9","api10","all"],
        default=["all"],
        help="Modules to run (default: all)"
    )
    parser.add_argument("--skip-ethics", action="store_true",
                        help="Skip ethics confirmation")
    
    parser.add_argument("--list-targets", action="store_true",
                        help="List available targets in config.yaml and exit")

    return parser.parse_args()


def list_available_targets(config_file: str):
    """Print all targets defined in config.yaml."""
    try:
        import yaml
        with open(config_file) as finding_rec:
            raw_text = yaml.safe_load(finding_rec)
        target_list = raw_text.get("targets", {})
        print(f"\n  Available targets in {config_file}:\n")
        for name, record_item in target_list.items():
            print(f"    {name:<20} -> {record_item.get('base_url', 'N/A')}")
        print(f"\n  Usage: python cli/main.py --target <name>")
        print(f"  Or add a new target to {config_file} using the template.\n")
    except Exception as e:
        print(f"  [!] Cannot read config: {record_item}")
    sys.exit(0)


def run_scan(cli_args):
    print_banner()

    
    if cli_args.list_targets:
        list_available_targets(cli_args.config)

    if cli_args.target:
       
        from core.config import load_config
        try:
            target_cfg = load_config(cli_args.config, cli_args.target)
            print(f"  Target     : {cli_args.target} ({target_cfg.target.base_url})")
        except ValueError as e:
            print(f"\n  [!] {e}")
            print(f"\n  TIP: Use --list-targets to see available targets")
            print(f"  TIP: Use --url mode to scan any API directly\n")
            sys.exit(1)
        except Exception as e:
            print(f"\n  [!] Config error: {e}")
            sys.exit(1)
    else:
        
        from core.config import build_config_from_args
        if not cli_args.user_a or not cli_args.pass_a or not cli_args.user_b or not cli_args.pass_b:
            print("\n  [!] --url mode requires --user-a --pass-a --user-b --pass-b")
            print("  Example:")
            print("    python cli/main.py \\")
            print("      --url https://api.example.com \\")
            print("      --auth-endpoint /api/auth/login \\")
            print("      --user-a alice@test.com --pass-a Pass@123 \\")
            print("      --user-b bob@test.com   --pass-b Pass@123\n")
            sys.exit(1)

        target_cfg = build_config_from_args(
            url=cli_args.url,
            auth_endpoint=cli_args.auth_endpoint,
            email_a=cli_args.user_a, pass_a=cli_args.pass_a,
            email_b=cli_args.user_b, pass_b=cli_args.pass_b,
            email_admin=cli_args.admin_email, pass_admin=cli_args.admin_pass,
            token_field=cli_args.token_field,
            token_prefix=cli_args.token_prefix,
            token_header=cli_args.token_header,
            auth_body_template=cli_args.auth_body,
        )
        print(f"  Target     : {cli_args.url} (direct URL mode)")

    print(f"  Target Type: {target_cfg.target.target_type}")
    print(f"  Config     : {cli_args.config}")
    print(f"  Output     : {cli_args.output}\n")

    if not cli_args.skip_ethics:
        from core.ethics_check import run_ethics_check
        if not run_ethics_check(target_cfg.target.base_url, cli_args.output):
            sys.exit(0)

    scan_start = datetime.datetime.now()
    os.makedirs(cli_args.output, exist_ok=True)

    from core.requester import Requester
    from core.auth_handler import AuthHandler
    from core.discovery import EndpointDiscovery
    from core.fp_filter import FPFilter, MetricsCalculator

    requester = Requester(
        base_url=target_cfg.target.base_url,
        timeout=target_cfg.scanning.timeout,
        retry_attempts=target_cfg.scanning.retry_attempts,
        token_header=getattr(target_cfg.target, "token_header", "Authorization"),
        token_prefix=target_cfg.target.token_prefix,
    )

    auth = AuthHandler(target_cfg.target)

    if not auth.initialize_sessions():
        print("  [!] Authentication failed  check credentials")
        print("  TIP: Verify the auth endpoint and token field name in config.yaml")
        sys.exit(1)

    print("\n   ENDPOINT DISCOVERY ")
    discovery = EndpointDiscovery(
        target_cfg.target.base_url,
        token=auth.token_a,
        openapi_paths=target_cfg.target.openapi_paths,
        token_header=getattr(target_cfg.target, "token_header", "Authorization"),
        token_prefix=target_cfg.target.token_prefix,
        endpoints_file=(cli_args.endpoints_file
                        or getattr(target_cfg.target, "endpoints_file", None)),
    )
    endpoints = discovery.run(token=auth.token_a)


    from modules.api1_bola import BOLAModule
    from modules.api2_broken_auth import BrokenAuthModule
    from modules.api3_bopla import BOPLAModule
    from modules.api4_resource import ResourceConsumptionModule
    from modules.api5_bfla import BFLAModule
    from modules.api6_business import BusinessLogicModule
    from modules.api7_ssrf import SSRFModule
    from modules.api8_misconfig import MisconfigModule
    from modules.api9_inventory import InventoryModule
    from modules.api10_unsafe import UnsafeConsumptionModule

    module_map = {
        "api1": BOLAModule,        "api2": BrokenAuthModule,
        "api3": BOPLAModule,       "api4": ResourceConsumptionModule,
        "api5": BFLAModule,        "api6": BusinessLogicModule,
        "api7": SSRFModule,        "api8": MisconfigModule,
        "api9": InventoryModule,   "api10": UnsafeConsumptionModule,
    }

    run_all = "all" in cli_args.modules
    modules_to_run = (
        ["api1","api2","api3","api4","api5","api6","api7","api8","api9","api10"]
        if run_all else cli_args.modules
    )

    all_results = []
    total_findings = 0

    print("\n" + "="*62)
    print("  RUNNING OWASP API TOP 10 SCAN")
    print("="*62)

    for field_name in modules_to_run:
        if field_name in module_map:
            module = module_map[field_name](requester, auth, target_cfg)
            findings = module.run(endpoints=endpoints)
            outcome = module.get_results()
            all_results.append(outcome)
            total_findings += len(findings)

    scan_end = datetime.datetime.now()

    #  False Positive Filter 
    print("\n  [*] Running False Positive Filter...")
    all_raw = []
    for http_resp in all_results:
        all_raw.extend(http_resp.get("findings", []))

    fp_filter = FPFilter(
        base_url=target_cfg.target.base_url, token=auth.token_a,
        token_header=getattr(target_cfg.target, "token_header", "Authorization"),
        token_prefix=target_cfg.target.token_prefix,
        token_b=auth.token_b,
    )
    filter_result = fp_filter.filter_findings(all_raw)

    print("\n  [*] Calculating Detection Metrics...")
    calc = MetricsCalculator()
    ground_truth = calc.get_ground_truth(
        target_name=cli_args.target,
        target_type=target_cfg.target.target_type,
    )
    metrics = calc.calculate(
        findings=filter_result["verified"],
        ground_truth=ground_truth,
        tool_name="ASTRA",
    )

    print("\n" + "="*62)
    print("  GENERATING REPORTS")
    print("="*62)

    from reporting.report_generator import ReportGenerator
    reporter = ReportGenerator(output_dir=cli_args.output)
    json_out, html_out, summary, coverage = reporter.generate(
        all_findings=all_results,
        target_url=target_cfg.target.base_url,
        scan_start=scan_start,
        scan_end=scan_end,
    )

    detected_count = sum(1 for result_value in coverage if result_value["detected"])
    duration = str(scan_end - scan_start).split(".")[0]

    print(f"""

                    SCAN COMPLETE                        

  Target     : {target_cfg.target.base_url:<42} 
  Duration   : {duration:<42} 
  Total      : {str(summary['total']) + ' findings':<42} 
  Critical   : {str(summary['critical']):<42} 
  High       : {str(summary['high']):<42} 
  Medium     : {str(summary['medium']):<42} 
  Coverage   : {str(detected_count) + '/10 OWASP API categories':<42} 

  Precision  : {str(metrics.get('precision_pct','N/A')) + '%':<42} 
  Recall     : {str(metrics.get('recall_pct','N/A')) + '%':<42} 
  F1 Score   : {str(metrics.get('f1_pct','N/A')) + '%':<42} 

  JSON Report: {str(json_out)[-42:]:<42} 
  HTML Report: {str(html_out)[-42:]:<42} 
""")

    

    return all_results


if __name__ == "__main__":
    args = parse_args()
    run_scan(args)
