#ASTRA mitigation layer

from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mitigation.groq_client import GroqClient, GroqError
from mitigation.project_index import ProjectIndex
from mitigation.patcher import Patcher
from mitigation.prompts import MODEL
from mitigation.remediator import Remediator

MODULE_CHOICES = ["api1", "api2", "api3", "api4", "api5",
                  "api6", "api7", "api8", "api9", "api10", "all"]


_FRAMEWORK_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_CODE_DIR = os.path.dirname(_FRAMEWORK_ROOT)
DEFAULT_KEY_FILE = os.path.join(_CODE_DIR, "groqcloud_api_key")
DEFAULT_FALLBACK_KEY_FILE = os.path.join(_CODE_DIR, "openrouter_api_key")


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        prog="mitigate",
        description="ASTRA mitigation layer - LLM-assisted, consent-gated source "
                    "patching with re-scan verification and automatic rollback.",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog=__doc__,
    )
    target = parser.add_argument_group("target")
    target.add_argument("--target", "-t", required=True,
                        help="named target from config.yaml (must already exist)")
    where = target.add_mutually_exclusive_group(required=True)
    where.add_argument("--source", "-s",
                       help="path to a single Python file (FastAPI-style app) that "
                            "will be patched")
    where.add_argument("--project", "-P",
                       help="root directory of a multi-file target (Django etc). "
                            "Routes are resolved through urls.py and include()")
    target.add_argument("--urlconf", nargs="+", default=[],
                        help="explicit urlconf file(s), relative to --project")
    target.add_argument("--config", "-c", default="config.yaml")
    target.add_argument("--output", "-o", default="./reports")
    target.add_argument("--modules", "-m", nargs="+", choices=MODULE_CHOICES,
                        default=["all"],
                        help="categories to scan, mitigate and verify (default: all)")

    control = parser.add_argument_group("control")
    control.add_argument("--dry-run", action="store_true",
                         help="write the patch and show the diff, but do not restart "
                              "or re-scan")
    control.add_argument("--plan-only", action="store_true",
                         help="scan and print the plan, then stop. No model calls, "
                              "no file changes")
    control.add_argument("--yes", "-y", action="store_true",
                         help="pre-approve every patchable finding (still requires "
                              "this flag to be explicit)")
    control.add_argument("--attempts", type=int, default=3,
                         help="model attempts per finding before giving up (default: 3)")
    control.add_argument("--passes", type=int, default=2,
                         help="fix/verify passes within one run: after the first pass "
                              "re-scans, findings that remain are retried with the "
                              "previous failure as feedback (default: 2)")
    control.add_argument("--model", default=MODEL)
    control.add_argument("--backup-root", default="mitigation_backups")
    control.add_argument("--max-tokens", type=int, default=4096,
                         help="max_completion_tokens per call (default: 4096)")
    control.add_argument("--api-timeout", type=int, default=120)
    control.add_argument("--pace", type=float, default=5.0,
                         help="minimum seconds between model calls; raise it if the "
                              "provider rate-limits you (default: 5)")
    control.add_argument("--quiet", action="store_true")
    control.add_argument("--api-url", default="",
                         help="OpenAI-compatible chat-completions URL. Default: Groq. "
                              "OpenRouter: https://openrouter.ai/api/v1/chat/completions")
    control.add_argument("--key-env", default="GROQ_API_KEY",
                         help="environment variable that holds the primary API key "
                              "(default: GROQ_API_KEY)")
    control.add_argument("--key-file", default=DEFAULT_KEY_FILE,
                         help="file holding the primary API key, used when the "
                              "environment variable is unset. Default: "
                              "<code dir>/groqcloud_api_key. Pass an empty string "
                              "to disable file lookup")
    control.add_argument("--no-json-mode", action="store_true",
                         help="do not send response_format=json_object (for gateways "
                              "or models that reject it)")
    control.add_argument("--fallback-model", default="nvidia/nemotron-3-super-120b-a12b:free",
                         help="model used when the primary's DAILY quota is used up "
                              "or it fails repeatedly (default: nemotron-3-super-120b "
                              "on OpenRouter's free tier)")
    control.add_argument("--fallback-url",
                         default="https://openrouter.ai/api/v1/chat/completions")
    control.add_argument("--fallback-key-env", default="OPENROUTER_API_KEY",
                         help="environment variable holding the fallback key "
                              "(default: OPENROUTER_API_KEY)")
    control.add_argument("--fallback-key-file", default=DEFAULT_FALLBACK_KEY_FILE,
                         help="file holding the fallback API key, used when the "
                              "fallback environment variable is unset. Default: "
                              "<code dir>/openrouter_api_key. Pass an empty string "
                              "to disable file lookup")
    control.add_argument("--fallback-after", type=int, default=3,
                         help="switch to the fallback after this many consecutive "
                              "primary failures, not only on a dead daily quota "
                              "(default: 3)")
    control.add_argument("--no-fallback", action="store_true")
    control.add_argument("--token-param", default="max_completion_tokens",
                         choices=["max_completion_tokens", "max_tokens"],
                         help="name of the output-token limit field")

    runtime = parser.add_argument_group("application lifecycle")
    runtime.add_argument("--health", default="",
                         help="URL polled until the app is up, e.g. http://localhost:9101/health")
    runtime.add_argument("--restart-cmd", default="",
                         help="command that STARTS the target app (run after each patch)")
    runtime.add_argument("--stop-cmd", default="",
                         help="command that stops the target app (run before --restart-cmd)")
    runtime.add_argument("--free-port", type=int, default=0,
                         help="kill whatever is listening on this port before restarting")
    runtime.add_argument("--login-settle", type=int, default=0,
                         help="seconds to wait before each verification scan, for "
                              "targets that throttle the login endpoint (the "
                              "previous scan exhausts it)")

    return parser.parse_args(argv)


def _port_mismatch(args, source: str) -> str:
    """Return a complaint if the ports in play do not agree, else ""."""
    problems = []
    base_url = ""
    if os.path.isfile(args.config):
        try:
            import yaml
            config = yaml.safe_load(open(args.config, encoding="utf-8")) or {}
            target = (config.get("targets") or {}).get(args.target) or {}
            base_url = str(target.get("base_url") or "")
        except Exception as exc:                       # noqa: BLE001
            return f"could not read {args.config}: {exc}"

    config_port = ""
    if "://" in base_url:
        tail = base_url.split("://", 1)[1]
        head = tail.split("/", 1)[0]
        if ":" in head:
            config_port = head.rsplit(":", 1)[1]

    health_port = ""
    if args.health and "://" in args.health:
        head = args.health.split("://", 1)[1].split("/", 1)[0]
        if ":" in head:
            health_port = head.rsplit(":", 1)[1]

    ports = {p for p in (str(args.free_port or ""), config_port, health_port) if p}
    if len(ports) > 1:
        if args.free_port and config_port and args.free_port != int(config_port):
            problems.append(
                f"--free-port {args.free_port} does not match the port in "
                f"{args.config} for target {args.target} ({config_port}); the run "
                f"would restart one app and scan another")
        if health_port and config_port and health_port != config_port:
            problems.append(
                f"--health is on port {health_port} but the scanner will test "
                f"port {config_port}")
        if health_port and args.free_port and health_port != str(args.free_port):
            problems.append(
                f"--health ({health_port}) and --free-port ({args.free_port}) "
                f"disagree")
    return "; ".join(problems)


def main(argv=None) -> int:
    
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    args = parse_args(argv)

    project = None
    if args.project:
        project_root = os.path.abspath(args.project)
        if not os.path.isdir(project_root):
            print(f"  [!] --project not found: {project_root}")
            return 2
        try:
            project = ProjectIndex(project_root, args.urlconf)
        except FileNotFoundError as exc:
            print(f"  [!] {exc}")
            return 2
        print(f"  project index: {project.describe()}")
        source = project_root
    else:
        source = os.path.abspath(args.source)
        if not os.path.isfile(source):
            print(f"  [!] --source not found: {source}")
            return 2
        if not os.path.splitext(source)[1] == ".py":
            print("  [!] --source must be a .py file")
            return 2

    modules = (["api1", "api2", "api3", "api4", "api5",
                "api6", "api7", "api8", "api9", "api10"]
               if "all" in args.modules else list(args.modules))

    
    mismatch = _port_mismatch(args, source)
    if mismatch:
        print(f"  [!] {mismatch}")
        print("      The scanner reads base_url from the config, so the app it tests "
              "is fixed by that file.")
        print("      Patch the config that --config points at, or pass a config "
              "copied for this run.")
        return 2

    if not args.plan_only:
        if not args.yes and not sys.stdin.isatty():
            print("  [!] Interactive consent needs a terminal. Re-run with --yes to "
                  "pre-approve, or use --plan-only to preview without changing anything.")
            return 2
        try:
            client_options = {}
            if args.api_url:
                client_options["url"] = args.api_url
                client_options["label"] = "api"
            client = GroqClient(model=args.model, timeout=args.api_timeout,
                                max_completion_tokens=args.max_tokens,
                                min_interval=args.pace, key_env=args.key_env,
                                key_file=args.key_file or None,
                                failover_after=args.fallback_after,
                                json_mode=not args.no_json_mode,
                                token_param=args.token_param, **client_options)
            if not args.no_fallback and GroqClient.resolve_key(
                    None, args.fallback_key_env, args.fallback_key_file or None):
                client.fallback = GroqClient(
                    model=args.fallback_model, url=args.fallback_url,
                    timeout=args.api_timeout, max_completion_tokens=args.max_tokens,
                    min_interval=args.pace, key_env=args.fallback_key_env,
                    key_file=args.fallback_key_file or None,
                    json_mode=not args.no_json_mode,
                    token_param="max_tokens", label="fallback")
                print(f"  [i] fallback model {args.fallback_model} is ready for when "
                      "the primary's daily quota runs out (or it fails "
                      f"{args.fallback_after} times in a row)")
            elif not args.no_fallback:
                where = args.fallback_key_env
                if args.fallback_key_file:
                    where += f" or the key file {args.fallback_key_file}"
                print(f"  [i] no fallback: no key in {where}; if the primary's "
                      "quota dies mid-run the run will stop cleanly instead of "
                      "retrying every finding")
        except GroqError as exc:
            print(f"  [!] {exc}")
            return 2
    else:
        client = None

    remediator = Remediator(
        target=args.target,
        source_file=source,
        modules=modules,
        config=args.config,
        output_dir=args.output,
        health_url=args.health,
        restart_cmd=args.restart_cmd,
        stop_cmd=args.stop_cmd,
        free_port=args.free_port,
        login_settle=args.login_settle,
        dry_run=args.dry_run,
        attempts=max(1, args.attempts),
        passes=max(1, args.passes),
        backup_root=args.backup_root,
        assume_yes=args.yes,
        verbose=not args.quiet,
        client=client,
        patcher=Patcher(source, backup_root=args.backup_root) if project is None else None,
        project=project,
    )

    if args.plan_only:
        return _plan_only(remediator)

    try:
        return remediator.run()
    except KeyboardInterrupt:
        print("\n  Interrupted. Rolling back.")
        remediator.rollback_all()
        return 130


def _plan_only(remediator: Remediator) -> int:
    """Scan, print the plan, exit. Touches nothing."""
    remediator.step("PHASE 1  -  BASELINE SCAN (existing ASTRA framework)")
    remediator.baseline = remediator.scan()
    if remediator.baseline is None:
        print("\n  The scan could not complete (throttled login, or the target is "
              "down). Fix that and try again.")
        return 2
    if not remediator.baseline:
        print("\n  No findings.")
        return 0
    remediator.step("PHASE 2  -  PLAN (nothing will be changed)")
    index = remediator._build_index()
    items = remediator.build_plan(remediator.baseline, index)
    from mitigation.consent import render_plan
    print(render_plan(items, remediator.target, MODEL))
    patchable = [i for i in items if i.function_name]
    print(f"  {len(patchable)}/{len(items)} finding(s) can be auto-patched.")
    for item in items:
        if not item.function_name:
            print(f"    SKIP {item.owasp_id} {item.method} {item.endpoint} - "
                  f"{item.reason_if_skipped}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
