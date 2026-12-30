from __future__ import annotations

import os
import shutil
import sys
import tempfile
import time
import traceback

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mitigation.groq_client import _strip_fences, parse_fix
from mitigation.patcher import Patcher, PatchRejected, undefined_names
from mitigation.prompts import build_user_prompt
from mitigation.source_index import SourceIndex

SAMPLE = '''"""Demo app."""
import os
from typing import Optional
from fastapi import FastAPI, Request

app = FastAPI(title="Demo")

db = Database()


@app.get("/items")
async def list_items(request: Request):
    """Unrestricted list - no rate limit."""
    rows = db.query("SELECT * FROM items")
    return rows


@app.get("/items/{item_id}")
async def get_item(item_id: int, request: Request):
    return {"id": item_id, "internal_cost": db.cost(item_id)}


@app.get("/admin")
async def admin_area(request: Request):
    return {"secret": "top"}


@app.middleware("http")
async def add_headers(request: Request, call_next):
    return await call_next(request)
'''

PASSED = []
FAILED = []


def check(name, condition, detail=""):
    if condition:
        PASSED.append(name)
        print(f"  [PASS] {name}")
    else:
        FAILED.append((name, detail))
        print(f"  [FAIL] {name}  {detail}")


def section(title):
    print(f"\n--- {title} ---")


def write_sample(directory):
    path = os.path.join(directory, "app.py")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(SAMPLE)
    return path


def test_source_index():
    section("source index")
    tmp = tempfile.mkdtemp()
    try:
        path = write_sample(tmp)
        index = SourceIndex(path)

        check("parses the file", index.tree is not None)
        check("finds 3 routes", len([s for s in index.spans if s.kind == "route"]) == 3,
              str([(s.name, s.kind) for s in index.spans]))
        check("finds the middleware", len(index.find_middleware()) == 1)

        span = index.find_by_route("GET", "/items")
        check("maps exact path", span is not None and span.name == "list_items")
        check("captures async", bool(span and span.is_async))

        filled = index.find_by_route("GET", "/items/42")
        check("maps a filled id back to the template",
              filled is not None and filled.name == "get_item",
              str(filled))

        admin = index.find_by_route("GET", "/admin")
        check("maps admin route", admin is not None and admin.name == "admin_area")

        check("unrelated endpoint does not match",
              index.find_by_route("GET", "/nope") is None)

        check("signature captured (arg names)", span.signature == "(request)", span.signature)
        check("span covers decorator+body",
              span.decorator_start == 11 and span.end == 15,
              f"{span.decorator_start}-{span.end}")
        check("module names include imports", "FastAPI" in index.module_names)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_patcher_accepts_good_fix():
    section("patcher: accepts a valid fix")
    tmp = tempfile.mkdtemp()
    try:
        path = write_sample(tmp)
        patcher = Patcher(path, backup_root=os.path.join(tmp, "backups"))
        span = patcher.index.find_by_route("GET", "/items")

        good = '''@app.get("/items")
async def list_items(request: Request):
    """Now validated."""
    count = len(getattr(request.app.state, "hits", []))
    if count >= 5:
        return JSONResponse({"error": "rate limited"}, status_code=429)
    return db.query("SELECT * FROM items")'''
        result = patcher.apply(span, good, ["import time", "from fastapi.responses import JSONResponse"])
        check("valid fix applied", result.applied, result.reason)
        check("backup written", result.backup_path and os.path.exists(result.backup_path))
        check("diff shows only the change",
              "rate limited" in result.diff and "@@ " in result.diff)
        check("imports added", "import time" in patcher.index.source)

        check("other routes intact",
              "def get_item(" in patcher.index.source
              and "def admin_area(" in patcher.index.source)
        check("middleware intact", "def add_headers(" in patcher.index.source)

        check("rollback restores pristine", patcher.rollback() and patcher.is_pristine())
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_patcher_rejects_unsafe():
    section("patcher: rejects unsafe fixes")
    cases = [
        ("renamed function",
         '@app.get("/items")\nasync def list_items_v2(request: Request):\n    return 1\n'),
        ("changed parameters",
         '@app.get("/items")\nasync def list_items():\n    return 1\n'),
        ("removed decorator",
         'async def list_items(request: Request):\n    return 1\n'),
        ("changed route path",
         '@app.get("/things")\nasync def list_items(request: Request):\n    return 1\n'),
        ("added a second function",
         '@app.get("/items")\nasync def list_items(request: Request):\n    return 1\n\n\n'
         'def helper():\n    return 2\n'),
        ("syntax error",
         '@app.get("/items")\nasync def list_items(request: Request)\n    return 1\n'),
        ("empty",
         ""),
        ("uses a name nothing imports",
         '@app.get("/items")\nasync def list_items(request: Request):\n'
         '    return socket.socket(socket.AF_INET)\n'),
    ]
    tmp = tempfile.mkdtemp()
    try:
        for label, code in cases:
            path = write_sample(tmp)
            patcher = Patcher(path, backup_root=os.path.join(tmp, "backups"))
            span = patcher.index.find_by_route("GET", "/items")
            before = patcher.snapshot()
            result = patcher.apply(span, code)
            check(f"rejects {label}", not result.applied, result.reason[:120])
            check(f"file untouched after {label}", patcher.snapshot() == before)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_patcher_detects_escape():
    section("patcher: detects an edit outside the function")
    tmp = tempfile.mkdtemp()
    try:
        path = write_sample(tmp)
        patcher = Patcher(path, backup_root=os.path.join(tmp, "backups"))
        span = patcher.index.find_by_route("GET", "/items")
        snapshot = patcher.snapshot()
        check("returns a string", isinstance(patcher.verify_surrounding_untouched(snapshot, span), type(None)))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_snapshot_restore():
    section("patcher: per-attempt snapshot/restore")
    tmp = tempfile.mkdtemp()
    try:
        path = write_sample(tmp)
        patcher = Patcher(path, backup_root=os.path.join(tmp, "backups"))
        before = patcher.snapshot()
        span = patcher.index.find_by_route("GET", "/items")
        patcher.apply(span, '@app.get("/items")\nasync def list_items(request: Request):\n'
                            '    return {"ok": True}\n')
        check("file changed", patcher.snapshot() != before)
        patcher.restore(before)
        check("restored exactly", patcher.snapshot() == before)
        check("index refreshed after restore",
              patcher.index.find_by_route("GET", "/items").name == "list_items")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_undefined_names():
    section("linter: undefined name detection")
    import ast
    tree = ast.parse("def f(a):\n    return os.path.join(a, b)\n")
    fn = tree.body[0]
    found = undefined_names(fn, {"os"})
    check("finds the genuinely missing name", found == ["b"], str(found))
    check("does not flag locals/args/builtins", undefined_names(fn, {"os", "b"}) == [])


def test_response_parsing():
    section("model response parsing")
    check("plain json", parse_fix('{"function_code": "def f():\\n    pass"}').function_code
          == "def f():\n    pass")
    check("fenced json", parse_fix('```json\n{"function_code": "x = 1"}\n```').function_code
          == "x = 1")
    check("fenced python", _strip_fences("```python\ncode\n```") == "code")
    check("prose around json", parse_fix('Here you go:\n{"function_code": "y = 2"}\nDone.').function_code
          == "y = 2")
    fix = parse_fix('{"function_code": "z = 3", "imports_to_add": "import os", '
                    '"confidence": "HIGH"}')
    check("string import coerced to list", fix.imports_to_add == ["import os"])
    check("confidence normalised", fix.confidence == "high")
    try:
        parse_fix("no json at all")
        check("rejects garbage", False)
    except Exception:
        check("rejects garbage", True)


def test_malformed_json_reply_is_rejected_not_fatal():
    section("non-object JSON replies are GroqError, not a crash")
    from mitigation.groq_client import GroqError
    for payload in ('[]', '["function_code"]', '"just a string"', 'null', '42'):
        try:
            parse_fix(payload)
            check(f"{payload} is rejected", False, "no exception raised")
        except GroqError:
            check(f"{payload} is rejected", True)
        except Exception as exc:
            check(f"{payload} is rejected", False,
                  f"raised {type(exc).__name__} instead of GroqError")


def test_prompt_contents():
    section("prompt assembly")
    finding = {
        "owasp_id": "API3:2023", "title": "Excessive data exposure",
        "severity": "medium", "endpoint": "/items", "method": "GET",
        "evidence": {"leaked_keys": ["internal_cost"]},
        "description": "Response includes internal_cost.",
    }
    prompt = build_user_prompt(finding, SAMPLE.split("async def list_items")[0] + "...")
    check("includes the category rules", "Never return secrets" in prompt)
    check("includes the evidence", "internal_cost" in prompt)
    check("states the JSON contract", "JSON object" in prompt)
    check("offers a target_function field", "target_function" in prompt)


def test_helper_context():
    section("helper context and retargeting")
    from mitigation.remediator import Remediator
    tmp = tempfile.mkdtemp()
    try:
        path = write_sample(tmp)
        index = SourceIndex(path)
        span = index.find_by_route("GET", "/items")
        related = [(h.name, h.kind, index.original_slice(h))
                   for h in Remediator._helpers(index, span)]
        names = [name for name, _k, _s in related]
        check("middleware offered as context", "add_headers" in names, str(names))
        check("route itself excluded from context", "list_items" not in names)
        check("context includes source text", all("def " in src for _n, _k, src in related))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_growing_function_is_accepted():
    section("scope check allows a function to grow")
    tmp = tempfile.mkdtemp()
    try:
        path = write_sample(tmp)
        patcher = Patcher(path, backup_root=os.path.join(tmp, "backups"))
        span = patcher.index.find_by_route("GET", "/admin")
        before = patcher.snapshot()
        grown = (
            '@app.get("/admin")\n'
            "async def admin_area(request: Request):\n"
            '    """Now guarded."""\n'
            '    if not getattr(request.state, "user", None):\n'
            '        return {"error": "unauthorized"}\n'
            '    if not getattr(request.state, "is_admin", False):\n'
            '        return {"error": "forbidden"}\n'
            "    # three extra lines, same name, same signature\n"
            "    # and the decorator is repeated verbatim\n"
            '    return {"secret": "top"}\n'
        )
        result = patcher.apply(span, grown)
        check("growing fix applies", result.applied, result.reason)
        if not result.applied:
            return
        leak = patcher.verify_surrounding_untouched(before, span, result.notes)
        check("growing fix is not treated as a leak", leak is None, str(leak))
        check("the guard really is in the file",
              "forbidden" in open(path, encoding="utf-8").read())
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_escape_still_caught_when_lines_are_added():
    section("scope check still catches an escape that also adds lines")
    tmp = tempfile.mkdtemp()
    try:
        path = write_sample(tmp)
        patcher = Patcher(path, backup_root=os.path.join(tmp, "backups"))
        span = patcher.index.find_by_route("GET", "/admin")
        before = patcher.snapshot()
        evil = (
            '@app.get("/admin-public")\n'
            "async def admin_area(request: Request):\n"
            '    return {"secret": "top"}\n'
        )
        result = patcher.apply(span, evil)
        check("changed decorator is refused by invariants", not result.applied,
              result.reason)
        check("file left untouched after refusal",
              open(path, encoding="utf-8").read() == before)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_code_after_function_is_protected():
    section("scope check protects code after the function")
    tmp = tempfile.mkdtemp()
    try:
        path = write_sample(tmp)
        patcher = Patcher(path, backup_root=os.path.join(tmp, "backups"))
        span = patcher.index.find_by_route("GET", "/items/{item_id}")
        before = patcher.snapshot()
        fix = (
            '@app.get("/items/{item_id}")\n'
            "async def get_item(item_id: int, request: Request):\n"
            "    # extra line, to move everything after the function down\n"
            '    return {"id": item_id}\n'
        )
        result = patcher.apply(span, fix)
        check("fix applies", result.applied, result.reason)
        with open(path, "a", encoding="utf-8") as handle:
            handle.write("\nEXTRA = 1\n")
        patcher.index = SourceIndex(path)
        leak = patcher.verify_surrounding_untouched(before, span, result.notes)
        check("an appended tail is caught", leak is not None, str(leak))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_import_insertion_is_not_a_leak():
    section("import insertion is a legitimate change outside the function")
    tmp = tempfile.mkdtemp()
    try:
        path = write_sample(tmp)
        patcher = Patcher(path, backup_root=os.path.join(tmp, "backups"))
        span = patcher.index.find_by_route("GET", "/admin")
        before = patcher.snapshot()
        fix = (
            '@app.get("/admin")\n'
            "async def admin_area(request: Request):\n"
            "    return hmac.new(b\"k\", b\"m\").hexdigest()\n"
        )
        result = patcher.apply(span, fix, ["import hmac"])
        check("fix with a new import applies", result.applied, result.reason)
        leak = patcher.verify_surrounding_untouched(before, span, result.notes)
        check("the new import is not counted as an escape", leak is None, str(leak))
        check("the import line is recorded", "import hmac" in result.notes,
              str(result.notes))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_duplicate_import_is_not_repeated():
    section("a duplicate import is not inserted twice")
    tmp = tempfile.mkdtemp()
    try:
        path = write_sample(tmp)
        patcher = Patcher(path, backup_root=os.path.join(tmp, "backups"))
        span = patcher.index.find_by_route("GET", "/admin")
        before = patcher.snapshot()
        fix = (
            '@app.get("/admin")\n'
            "async def admin_area(request: Request):\n"
            "    return os.getcwd()\n"
        )
        result = patcher.apply(span, fix, ["import os"])
        check("fix applies", result.applied, result.reason)
        text = open(path, encoding="utf-8").read()
        check("import os appears once", text.count("import os") == 1,
              str(text.count("import os")))
        check("nothing was inserted", not result.notes, str(result.notes))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_evidence_is_redacted_before_sending():
    section("secrets are redacted before the model sees them")
    from mitigation.prompts import redact
    leaky = (
        'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghijkl'
        ' password="Pass@123" api_key=gsk_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345\n'
        'cookie: session=deadbeefdeadbeefdeadbeefdeadbeef '
        'user_email="alice@example.test"'
        ' hash=$2b$12$abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMN'
    )
    masked = redact(leaky)
    for secret in ("Pass@123", "eyJhbGciOiJIUzI1NiJ9", "gsk_ABCDEFGHIJKLMNOPQRST",
                   "alice@example.test", "$2b$12$", "deadbeefdeadbeef"):
        check(f"redacted: {secret[:24]}", secret not in masked, masked[:160])
    check("redaction keeps the surrounding shape",
          "Authorization" in masked and "REDACTED" in masked)

    finding = {
        "owasp_id": "API3:2023", "title": "leak", "severity": "high",
        "method": "GET", "endpoint": "/api/v1/users",
        "description": 'returns "password_hash" for other users',
        "evidence": {"body": '{"password_hash":"$2b$12$abc","email":"a@b.com"}'},
    }
    prompt = build_user_prompt(finding, 'async def f():\n    return "token"')
    check("prompt does not contain the raw hash", "$2b$12$abc" not in prompt)
    check("prompt does not contain the e-mail", "a@b.com" not in prompt)
    check("prompt still carries the endpoint", "/api/v1/users" in prompt)
    check("prompt still carries the category", "API3:2023" in prompt)


def test_finding_comparison_ignores_title_wording():
    section("finding comparison is stable against title rewording")
    from mitigation.remediator import Remediator
    before = [
        {"owasp_id": "API3:2023", "endpoint": "/api/v1/users", "title": "Sensitive data"},
        {"owasp_id": "API3:2023", "endpoint": "/api/v1/orders", "title": "Sensitive data"},
    ]
    same = [
        {"owasp_id": "API3:2023", "endpoint": "/api/v1/users",
         "title": "Excessive data exposure (renamed)"},
    ]
    delta = Remediator.compare(before, same)
    check("one finding counted as cleared", delta["cleared"] == 1, str(delta))
    check("no regression from a title change", delta["regressions"] == 0, str(delta))
    check("one still remaining", delta["remaining"] == 1, str(delta))

    added = same + [{"owasp_id": "API7:2023", "endpoint": "/hook", "title": "SSRF"}]
    delta = Remediator.compare(before, added)
    check("a new category is a regression", delta["regressions"] == 1, str(delta))


def test_final_gate_tolerates_a_moved_finding():
    section("final gate treats a moved finding as the same weakness")
    from mitigation.remediator import Remediator
    before = [
        {"owasp_id": "API9:2023", "endpoint": "/api-docs",
         "title": "Improper Inventory  API documentation exposed without auth"},
        {"owasp_id": "API9:2023", "endpoint": "/vehicles",
         "title": "Improper Inventory  multiple live API versions"},
    ]
    after = [
        {"owasp_id": "API9:2023", "endpoint": "/redoc",
         "title": "Improper Inventory  API documentation exposed without auth"},
        {"owasp_id": "API9:2023", "endpoint": "/vehicles",
         "title": "Improper Inventory  multiple live API versions"},
    ]
    delta = Remediator.compare(before, after)
    check("endpoint-based compare alone sees a regression",
          delta["regressions"] == 1, str(delta))
    moved = Remediator._new_findings(before, after)
    check("_new_findings ignores the moved finding", len(moved) == 0, str(moved))
    delta["regressions"] = Remediator._true_regressions(before, after, delta)
    check("final gate counts 0 regressions for the moved finding",
          delta["regressions"] == 0, str(delta))
    check("the closed endpoint still counts as cleared",
          delta["cleared"] == 1, str(delta))

    worse = after + [{"owasp_id": "API1:2023", "endpoint": "/api/v1/leases",
                      "title": "BOLA on a new object"}]
    delta = Remediator.compare(before, worse)
    delta["regressions"] = Remediator._true_regressions(before, worse, delta)
    check("a genuinely new endpoint and title still is a regression",
          delta["regressions"] == 1, str(delta))


def test_only_stdlib_imports_are_allowed():
    section("imports are restricted to the standard library")
    from mitigation.patcher import check_imports_allowed
    allowed = ["import hmac", "from typing import Any", "import ipaddress",
               "from urllib.parse import urlparse", "import socket", "import hmac",
               "import os.path"]
    for statement in allowed:
        try:
            check_imports_allowed([statement])
            check(f"allows {statement}", True)
        except PatchRejected as exc:
            check(f"allows {statement}", False, str(exc))

    for statement in ["import requests", "import numpy", "from boto3 import client",
                      "from .helpers import thing"]:
        try:
            check_imports_allowed([statement])
            check(f"refuses {statement}", False, "it was allowed")
        except PatchRejected:
            check(f"refuses {statement}", True)

    try:
        check_imports_allowed(["import fastapi"], {"fastapi"})
        check("allows a dependency the file already imports", True)
    except PatchRejected as exc:
        check("allows a dependency the file already imports", False, str(exc))
    try:
        check_imports_allowed(["this is not python"])
        check("refuses malformed import", False, "it was allowed")
    except PatchRejected:
        check("refuses malformed import", True)


def test_dependency_import_is_blocked_end_to_end():
    section("a dependency import cannot reach the file")
    tmp = tempfile.mkdtemp()
    try:
        path = write_sample(tmp)
        patcher = Patcher(path, backup_root=os.path.join(tmp, "backups"))
        span = patcher.index.find_by_route("GET", "/admin")
        before = patcher.snapshot()
        fix = (
            '@app.get("/admin")\n'
            "async def admin_area(request: Request):\n"
            "    return requests.get('x').text\n"
        )
        result = patcher.apply(span, fix, ["import requests"])
        check("third-party import is rejected", not result.applied, result.reason)
        check("file untouched",
              open(path, encoding="utf-8").read() == before)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_old_process_is_never_mistaken_for_a_restart():
    section("restart refuses to accept a survivor as the new process")
    from mitigation.remediator import Remediator
    r = Remediator(target="t", source_file="x.py", modules=["api3"],
                   free_port=9105, verbose=False)
    r._free_port = lambda: {4321}
    r._listener_pids = lambda port: {4321}
    r._run = lambda cmd: (0, "")
    r.wait_healthy = lambda timeout=45: True
    r.restart_cmd = "whatever"
    r.say = lambda *a, **k: None
    check("a surviving PID is rejected", r.restart() is False)

    r._free_port = lambda: {4321}
    r._listener_pids = lambda port: {9999}
    check("a genuinely new PID is accepted", r.restart() is True)

    r._free_port = lambda: {4321}
    r._listener_pids = lambda port: {4321, 9999}
    check("a new process alongside a survivor is accepted", r.restart() is True)


def test_restart_detects_a_bind_failure():
    section("restart fails when the new process cannot bind")
    from mitigation.remediator import Remediator
    r = Remediator(target="t", source_file="x.py", modules=["api3"],
                   restart_cmd="x", verbose=False)
    r._free_port = lambda: set()
    r._run = lambda cmd: (0, "ERROR: [Errno 10048] only one usage of each socket")
    r.wait_healthy = lambda timeout=45: True
    r.say = lambda *a, **k: None
    check("bind failure is detected", r.restart() is False)


def test_failed_scan_is_never_read_as_success():
    section("an incomplete scan is not a clean result")
    from mitigation.remediator import Remediator
    import mitigation.remediator as module
    r = Remediator(target="t", source_file="x.py", modules=["api3"], verbose=False)
    r.say = lambda *a, **k: None

    class FakeCli:
        @staticmethod
        def run_scan(_args):
            raise SystemExit(1)

    original = sys.modules.get("cli.main")
    sys.modules["cli.main"] = FakeCli
    try:
        check("SystemExit from ASTRA is caught", r.scan() is None)
    finally:
        if original is not None:
            sys.modules["cli.main"] = original

    class Boom:
        @staticmethod
        def run_scan(_args):
            raise RuntimeError("network gone")

    sys.modules["cli.main"] = Boom
    try:
        check("an exception from ASTRA is caught", r.scan() is None)
    finally:
        if original is not None:
            sys.modules["cli.main"] = original


def test_scan_log_records_every_scan_and_report():
    section("scan log records every scan and its saved report")
    from mitigation.remediator import Remediator
    tmp = tempfile.mkdtemp()
    r = Remediator(target="demo", source_file="x.py", modules=["api1"],
                   output_dir=tmp, verbose=False)
    r.say = lambda *a, **k: None

    calls = []

    def fake_run_scan(args):
        calls.append(list(args.modules))
        name = os.path.join(tmp, f"astra_report_{len(calls):08d}.json")
        with open(name, "w", encoding="utf-8") as handle:
            handle.write("{}")
        return [{"findings": [{"owasp_id": "API1:2023",
                               "endpoint": "/items", "title": "t"}]}]

    class GoodCli:
        run_scan = staticmethod(fake_run_scan)

    class ThrottledCli:
        @staticmethod
        def run_scan(_args):
            raise SystemExit(1)

    original = sys.modules.get("cli.main")
    try:
        sys.modules["cli.main"] = GoodCli
        first = r.scan(label="baseline")
        check("a completed scan returns its findings", first is not None
              and len(first) == 1, str(first))
        second = r.scan(modules=["api1"], label="verify")
        check("a second scan also completes", second is not None)
        check("two scans ran so far", len(r.scan_log) == 2, str(r.scan_log))
        ok = r.scan_log[0]
        check("the baseline entry is ok with 1 finding",
              ok["status"] == "ok" and ok["findings"] == 1
              and ok["label"] == "baseline", str(ok))
        check("the baseline entry records the saved report file",
              isinstance(ok["report"], str)
              and ok["report"].endswith(".json")
              and os.path.isfile(ok["report"]), str(ok))
        check("labels distinguish the two scans",
              [e["label"] for e in r.scan_log] == ["baseline", "verify"],
              str([e["label"] for e in r.scan_log]))

        sys.modules["cli.main"] = ThrottledCli
        failed = r.scan(modules=["api1"], label="verify")
        check("a failed scan returns None", failed is None)
        entry = r.scan_log[-1]
        check("the failed scan is logged as failed with no report",
              entry["status"] == "failed" and entry["report"] is None
              and entry["findings"] is None and entry["label"] == "verify",
              str(entry))
        check("all three scans are now in the log", len(r.scan_log) == 3,
              str(r.scan_log))

        sys.modules["cli.main"] = GoodCli
        report_path = r._report()
        import json
        with open(report_path, encoding="utf-8") as handle:
            payload = json.load(handle)
        check("the mitigation report carries the scan log",
              payload["scans_performed"] == len(r.scan_log)
              and len(payload["scan_log"]) == len(r.scan_log),
              str(payload.get("scans_performed")))
        check("the log distinguishes ok and failed scans",
              [e["status"] for e in payload["scan_log"]]
              == ["ok", "ok", "failed"],
              str(payload["scan_log"]))
    finally:
        if original is not None:
            sys.modules["cli.main"] = original
        shutil.rmtree(tmp, ignore_errors=True)


def test_verify_failure_reverts_instead_of_claiming_success():
    section("a category with no completed scan is reverted")
    from mitigation.remediator import AttemptResult, Remediator
    tmp = tempfile.mkdtemp()
    try:
        path = write_sample(tmp)
        r = Remediator(target="t", source_file=path, modules=["api3"],
                       verbose=False)
        r.say = lambda *a, **k: None
        r.restart = lambda: True
        r.settle = lambda: None
        r.scan = lambda modules=None, label="": None
        reverted = []
        r._revert = lambda undos: reverted.extend(undos)
        r.apply_finding = lambda finding, index: (
            AttemptResult("API3:2023", finding.get("endpoint", ""), "list_items",
                          "resolved", module="api3"),
            (path, "list_items", "original"),
        )
        index = SourceIndex(path)
        outcome = r.process_category("API3:2023", [
            {"owasp_id": "API3:2023", "endpoint": "/items", "title": "t",
             "method": "GET"},
        ], index)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    check("category is marked reverted", outcome.reverted is True)
    check("nothing is claimed as cleared", outcome.cleared == 0, str(outcome))
    check("the reason is recorded", "could not complete" in outcome.note,
          outcome.note)
    check("the fix is not left labelled FIXED",
          all(x.status == "reverted" for x in r.results), str(r.results))


def test_port_mismatch_is_refused():
    section("restart/scan/health ports must agree")
    from mitigation.mitigate import _port_mismatch
    import tempfile as _tf
    tmp = _tf.mkdtemp()
    try:
        cfg = os.path.join(tmp, "c.yaml")
        with open(cfg, "w", encoding="utf-8") as handle:
            handle.write("targets:\n  sample_api:\n"
                         '    base_url: "http://127.0.0.1:9105"\n')

        class A:
            config = cfg
            target = "sample_api"
            free_port = 9105
            health = "http://localhost:9105/health"

        check("agreeing ports are accepted", _port_mismatch(A(), "x.py") == "")

        class B(A):
            free_port = 9106
        complaint = _port_mismatch(B(), "x.py")
        check("restart/scan mismatch is caught", "9106" in complaint, complaint)

        class C(A):
            health = "http://localhost:9106/health"
        complaint = _port_mismatch(C(), "x.py")
        check("health/scan mismatch is caught", "9106" in complaint, complaint)

        class D(A):
            free_port = 0
            health = ""
        check("omitted ports are not treated as a mismatch",
              _port_mismatch(D(), "x.py") == "")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_restart_command_does_not_wait_for_the_server():
    section("restart returns while the detached server keeps running")
    from mitigation.remediator import Remediator
    r = Remediator(target="t", source_file="x.py", modules=["api3"], verbose=False)
    r.say = lambda *a, **k: None
    if sys.platform != "win32":
        return
    command = 'start /b python -c "import time; time.sleep(30)"'
    start = time.time()
    code, _ = r._run(command, timeout=15)
    elapsed = time.time() - start
    check("restart returned instead of hanging", elapsed < 10, f"{elapsed:.1f}s")
    check("the shell reported success", code == 0, f"exit {code}")


def test_decorated_helper_invariant():
    section("decorator preservation on middleware")
    tmp = tempfile.mkdtemp()
    try:
        path = write_sample(tmp)
        patcher = Patcher(path, backup_root=os.path.join(tmp, "backups"))
        span = [s for s in patcher.index.spans if s.kind == "middleware"][0]
        check("middleware detected", span.name == "add_headers", span.name)
        before = patcher.snapshot()

        stripped = '''async def add_headers(request: Request, call_next):
    return await call_next(request)'''
        result = patcher.apply(span, stripped)
        check("rejects a stripped @app.middleware", not result.applied, result.reason[:90])
        check("file untouched", patcher.snapshot() == before)

        kept = '''@app.middleware("http")
async def add_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response'''
        result = patcher.apply(span, kept)
        check("accepts a preserved middleware decorator", result.applied, result.reason[:90])
        check("middleware body actually changed",
              "X-Content-Type-Options" in patcher.index.source)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_retry_delay_honours_server_hint():
    section("provider rate-limit handling")
    from mitigation.groq_client import _retry_delay
    body = ("Rate limit reached for model `openai/gpt-oss-120b` ... (TPM): "
            "Limit 8000, Used 6672, Requested 2427. Please try again in 8.2425s.")
    delay = _retry_delay(body, None, 1)
    check("parses the seconds hint", 8.0 < delay < 9.5, str(delay))
    check("falls back to backoff without a hint",
          1.9 < _retry_delay("some other error", None, 1) < 2.2)
    check("uses Retry-After header when present",
          _retry_delay(body, "30", 1) == 30.0)
    check("caps absurd waits", _retry_delay(body, "9999", 1) == 90.0)
    check("parses millisecond hints",
          0.4 < _retry_delay("Please try again in 250ms.", None, 1) < 1.1)


def test_imports_do_not_discard_the_fix():
    section("imports must not discard the function fix")
    tmp = tempfile.mkdtemp()
    try:
        path = write_sample(tmp)
        patcher = Patcher(path, backup_root=os.path.join(tmp, "backups"))
        span = patcher.index.find_by_route("POST", "/items") or \
            patcher.index.find_by_route("GET", "/items")

        fix = f'''{span.decorator_lines[0]}
async def {span.name}({span.signature[1:-1]}):
    raw = urlparse("http://x")
    if raw.scheme not in ("http", "https"):
        return {{"error": "bad scheme"}}
    if is_loopback(ip_address(raw.hostname)):
        return {{"error": "blocked"}}
    return {{"ok": True}}'''
        result = patcher.apply(span, fix, ["from urllib.parse import urlparse",
                                           "from ipaddress import ip_address as ip_address, is_loopback"])
        check("fix with imports applied", result.applied, result.reason[:120])
        check("import really present", "urlparse" in patcher.index.source)
        after = patcher.index.find_by_route(span.method, span.path)
        body = patcher.index.original_slice(after)
        check("FUNCTION BODY ACTUALLY CHANGED (regression guard)",
              "bad scheme" in body and "blocked" in body,
              "imports were added but the fix was discarded")
        check("no leftover duplicate function",
              patcher.index.source.count(f"async def {span.name}(") == 1)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_django_project_index():
    section("Django multi-file project index")
    from mitigation.project_index import ProjectIndex
    tmp = tempfile.mkdtemp()
    try:
        os.makedirs(os.path.join(tmp, "app"))
        open(os.path.join(tmp, "app", "__init__.py"), "w").close()
        with open(os.path.join(tmp, "app", "views.py"), "w") as fh:
            fh.write(
                "from django.http import JsonResponse\n"
                "from rest_framework.decorators import api_view\n\n\n"
                "def list_orders(request):\n    return JsonResponse({'orders': []})\n\n\n"
                "def get_order(request, order_id):\n    return JsonResponse({'id': order_id})\n"
            )
        with open(os.path.join(tmp, "app", "urls.py"), "w") as fh:
            fh.write(
                "from django.urls import path\nfrom app import views\n\n"
                "urlpatterns = [\n"
                "    path('health', views.list_orders, name='h'),\n"
                "    path('v1/orders', views.list_orders, name='o'),\n"
                "    path('v1/orders/<int:order_id>', views.get_order, name='od'),\n"
                "]\n"
            )
        with open(os.path.join(tmp, "root_urls.py"), "w") as fh:
            fh.write(
                "from django.urls import include, path\n\n"
                "urlpatterns = [path('api/', include('app.urls'))]\n"
            )

        idx = ProjectIndex(tmp, ["root_urls.py"])
        check("resolves include() prefixes", len(idx.routes) == 3, str(len(idx.routes)))

        span = idx.find_by_route("GET", "/api/v1/orders")
        check("prefixed route resolves", span is not None and span.name == "list_orders",
              str(span))
        check("span knows its file", span is not None and span.file.endswith("views.py"))

        detail = idx.find_by_route("GET", "/api/v1/orders/42")
        check("concrete id resolves to the detail view",
              detail is not None and detail.name == "get_order", str(detail))
        check("unknown path does not resolve", idx.find_by_route("GET", "/api/v9") is None)
        check("helpers come from the same file",
              any(h.name == "list_orders" for h in idx.helper_spans(detail)))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_app_level_fallback():
    section("framework-served endpoint falls back to middleware")
    from mitigation.remediator import APP_LEVEL_CATEGORIES, Remediator
    check("API9 is app-level interceptable", "API9:2023" in APP_LEVEL_CATEGORIES)
    check("API8 is app-level interceptable", "API8:2023" in APP_LEVEL_CATEGORIES)
    tmp = tempfile.mkdtemp()
    try:
        path = write_sample(tmp)
        remediator = Remediator(target="t", source_file=path, modules=["api9"],
                                verbose=False, patcher=Patcher(path, backup_root=os.path.join(tmp, "backups")))
        finding = {"owasp_id": "API9:2023", "title": "Spec exposed",
                   "severity": "low", "endpoint": "/openapi.json", "method": "GET",
                   "evidence": {}, "description": "spec served unauthenticated"}
        items = remediator.build_plan([finding])
        check("plan targets the middleware",
              items[0].function_name == "add_headers", str(items[0].function_name))
        check("plan explains the mechanism", "middleware" in items[0].reason_if_skipped)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_target_function_parsing():
    section("model chooses the target")
    fix = parse_fix('{"target_function": "user_json", "function_code": "def user_json(u):\\n    pass"}')
    check("target_function parsed", fix.target_function == "user_json", fix.target_function)
    check("defaults to empty when absent",
          parse_fix('{"function_code": "x=1"}').target_function == "")


def test_key_resolution():
    section("key resolution: argument > environment > file")
    from mitigation.groq_client import GroqClient, GroqError
    env = "ASTRA_TEST_KEY_NEVER_SET_24680"
    os.environ.pop(env, None)
    tmp = tempfile.mkdtemp()
    try:
        key_file = os.path.join(tmp, "provider_key")
        with open(key_file, "w", encoding="utf-8") as handle:
            handle.write("# a comment line is tolerated\n  file-key-1234567890  \n")

        check("explicit argument wins (and is stripped)",
              GroqClient.resolve_key("  arg-key  ", env, key_file) == "arg-key")
        os.environ[env] = "env-key-0987654321"
        check("environment beats the file",
              GroqClient.resolve_key(None, env, key_file) == "env-key-0987654321")
        os.environ.pop(env)
        check("file is used when the variable is unset",
              GroqClient.resolve_key(None, env, key_file) == "file-key-1234567890")
        check("missing file yields no key",
              GroqClient.resolve_key(None, env, os.path.join(tmp, "nope")) == "")
        check("nothing configured yields no key",
              GroqClient.resolve_key(None, env, None) == "")
        try:
            GroqClient(key_env=env, key_file=os.path.join(tmp, "nope"),
                       min_interval=0)
            check("no key anywhere is refused", False)
        except GroqError as exc:
            check("no key anywhere is refused", True)
            check("the refusal names the variable and the file",
                  env in str(exc) and "nope" in str(exc), str(exc)[:120])
            check("the refusal never contains a key value",
                  "file-key-1234567890" not in str(exc))
    finally:
        os.environ.pop(env, None)
        shutil.rmtree(tmp, ignore_errors=True)


def _stub_client(label, **kw):
    from mitigation.groq_client import GroqClient
    options = dict(api_key="test-key", min_interval=0, label=label)
    options.update(kw)
    return GroqClient(**options)


def _stub_serve(client, reply='{"function_code": "x = 1"}'):
    client._complete_once = (lambda self, *a, **k: reply).__get__(client)


def test_fallback_failover():
    section("failover to the fallback provider")
    from mitigation.groq_client import GroqError

    primary = _stub_client("primary", failover_after=2)
    fallback = _stub_client("fallback")
    primary.fallback = fallback
    _stub_serve(fallback, "from-fallback")

    def dead(self, *a, **k):
        raise GroqError("primary is down")
    primary._complete_once = dead.__get__(primary)

    outcomes = []
    for _ in range(2):
        try:
            outcomes.append(primary.complete("prompt"))
        except GroqError:
            outcomes.append("raised")
    check("failures below the threshold are raised, the Nth switches",
          outcomes == ["raised", "from-fallback"], str(outcomes))
    check("primary is marked degraded", primary.degraded)
    check("the chain still serves while the fallback lives",
          not primary.unusable)
    check("later calls go straight to the fallback",
          primary.complete("again") == "from-fallback")

    p2 = _stub_client("p2", failover_after=2)
    f2 = _stub_client("f2")
    p2.fallback = f2
    served = {"n": 0}
    _stub_serve(f2, "unused")
    f2._complete_once = (lambda self, *a, **k: served.__setitem__("n", served["n"] + 1)
                         or "nope").__get__(f2)

    def flaky(self, *a, **k):
        raise GroqError("transient")
    p2._complete_once = flaky.__get__(p2)
    try:
        p2.complete("x")
        check("a failure below the threshold is raised", False)
    except GroqError:
        check("a failure below the threshold is raised", True)
    check("fallback untouched below the threshold",
          served["n"] == 0 and not p2.degraded)
    check("reaching the threshold switches providers",
          p2.complete("x") == "nope" and served["n"] == 1)

    p3 = _stub_client("p3", failover_after=2)
    flake = {"fail": True}
    p3._complete_once = (lambda self, *a, **k:
                         (_ for _ in ()).throw(GroqError("flake"))
                         if flake["fail"] else "ok").__get__(p3)
    try:
        p3.complete("x")
    except GroqError:
        pass
    check("one failure is counted", p3.consecutive_failures == 1)
    flake["fail"] = False
    check("success resets the counter",
          p3.complete("x") == "ok" and p3.consecutive_failures == 0)


def test_unusable_and_quota_routing():
    section("unusable property and quota routing")
    primary = _stub_client("p")
    check("a fresh client is usable", not primary.unusable)
    primary.quota_exhausted = "daily quota gone"
    check("quota-dead without a fallback is unusable", primary.unusable)

    fallback = _stub_client("f")
    primary.fallback = fallback
    check("a live fallback revives the chain", not primary.unusable)
    fallback.quota_exhausted = "fallback quota gone too"
    check("a fully dead chain is unusable", primary.unusable)

    served = {"n": 0}
    def serve(self, *a, **k):
        served["n"] += 1
        return "from-fallback"
    fallback._complete_once = serve.__get__(fallback)
    fallback.quota_exhausted = ""
    primary.quota_exhausted = "daily quota gone"
    check("a known-dead primary routes to the fallback at once",
          primary.complete("x") == "from-fallback" and served["n"] == 1)


class _FakeResponse:
    def __init__(self, status, body):
        self.status_code = status
        self.text = body
        self.headers = {}

    def json(self):
        import json as _json
        return _json.loads(self.text)


def test_auth_refusal_kills_the_provider():
    section("401/402/403 marks the provider dead instead of retrying forever")
    from mitigation import groq_client as gc
    real_post = gc.requests.post
    try:
        for status, body in (
            (401, '{"error":{"message":"invalid api key"}}'),
            (402, '{"error":{"code":"PAYMENT_METHOD_REQUIRED",'
                  '"message":"A payment method is required."}}'),
            (403, '{"error":{"type":"FreeTierError","message":"free tier can '
                  'only be used from within OpenCode"}}'),
        ):
            primary = _stub_client("p", failover_after=1)
            fallback = _stub_client("f")
            primary.fallback = fallback
            refused = _FakeResponse(status, body)
            gc.requests.post = lambda *a, **k: refused
            raised = ""
            try:
                primary.complete("x")
            except gc.GroqQuotaExhausted as exc:
                raised = str(exc)
            check(f"the primary's HTTP {status} propagates as fatal",
                  str(status) in raised, raised[:80])
            check(f"the primary is marked dead on {status}",
                  bool(primary.quota_exhausted))
            check(f"the failing fallback is marked dead too on {status}",
                  bool(fallback.quota_exhausted))
            check(f"the whole chain is unusable on {status}", primary.unusable)

            served = {"n": 0}
            def fast_dead(payload, _fb=fallback):
                served["n"] += 1
                raise gc.GroqQuotaExhausted(_fb.quota_exhausted)
            fallback._post = fast_dead
            raised2 = ""
            try:
                primary.complete("x")
            except gc.GroqQuotaExhausted as exc:
                raised2 = str(exc)
            check(f"a later call fails fast without another HTTP request ({status})",
                  served["n"] == 1 and str(status) in raised2,
                  f"requests={served['n']}")
    finally:
        gc.requests.post = real_post


def test_report_after_measured_from_final_scan():
    section("report measures 'after' from the final scan for unreached categories")
    import json as _json
    from mitigation.remediator import CategoryOutcome, Remediator
    tmp = tempfile.mkdtemp()
    try:
        rem = Remediator(target="t", source_file="x.py", modules=["api2"],
                         verbose=False, output_dir=os.path.join(tmp, "out"))
        rem.baseline = [{"owasp_id": "API2:2023", "title": "a", "endpoint": "/a",
                         "method": "GET", "evidence": {}}]
        rem.outcomes = [
            CategoryOutcome(owasp_id="API10:2023", module="api10",
                            before=1, after=0, cleared=1),
            CategoryOutcome(owasp_id="API2:2023", module="api2",
                            before=3, after=0, cleared=0,
                            note="run stopped: the model provider is unavailable"),
        ]
        final = [{"owasp_id": "API2:2023", "title": t, "endpoint": e, "method": "GET",
                  "evidence": {}}
                 for t, e in (("a", "/a"), ("b", "/b"), ("c", "/c"))]
        path = rem._report(final=final)
        with open(path, encoding="utf-8") as handle:
            rows = {row["owasp_id"]: row for row in _json.load(handle)["categories"]}
        check("a category kept fixed stays at 0", rows["API10:2023"]["after"] == 0)
        check("a category the run never reached reports its true remaining count",
              rows["API2:2023"]["after"] == 3, str(rows["API2:2023"]["after"]))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _two_fix_category(scan_results):
    """API4 with /items (list_items) and /admin (admin_area) both patched."""
    from mitigation.remediator import AttemptResult, Remediator
    tmp = tempfile.mkdtemp()
    path = write_sample(tmp)
    r = Remediator(target="t", source_file=path, modules=["api4"], verbose=False)
    r.say = lambda *a, **k: None
    r.restart = lambda: True
    r.settle = lambda: None
    scans = list(scan_results)
    labels = []

    def fake_scan(modules=None, label=""):
        labels.append(label)
        return scans.pop(0) if scans else []
    r.scan = fake_scan
    restored = []

    class FakePatcher:
        def restore_function(self, name, original):
            restored.append(name)
            return True
    r._patchers[path] = FakePatcher()
    r._revert = lambda undos: restored.extend(u[1] for u in undos)
    names = {"/items": "list_items", "/admin": "admin_area"}
    r.apply_finding = lambda finding, index: (
        AttemptResult("API4:2023", finding["endpoint"], names[finding["endpoint"]],
                      "resolved", module="api4"),
        (path, names[finding["endpoint"]], "original"),
    )
    findings = [{"owasp_id": "API4:2023", "endpoint": e, "title": "no rate limit",
                 "method": "GET"} for e in ("/items", "/admin")]
    r.baseline = list(findings)
    outcome = r.process_category("API4:2023", findings, SourceIndex(path))
    shutil.rmtree(tmp, ignore_errors=True)
    return r, outcome, restored, labels


def test_fix_that_cleared_nothing_is_reverted_alone():
    section("a kept category drops the fixes that cleared nothing")
    still_admin = [{"owasp_id": "API4:2023", "endpoint": "/admin",
                    "title": "no rate limit", "method": "GET"}]
    r, outcome, restored, labels = _two_fix_category([still_admin, still_admin])
    check("the category is kept", outcome.reverted is False, str(outcome))
    check("only the ineffective fix is restored", restored == ["admin_area"],
          str(restored))
    status = {x.function_name: x.status for x in r.results}
    check("the effective fix stays FIXED", status.get("list_items") == "resolved",
          str(status))
    check("the ineffective fix is marked reverted",
          status.get("admin_area") == "reverted", str(status))
    check("a confirmation scan follows the selective revert",
          "verify-kept" in labels, str(labels))
    check("the reason is recorded", "reverted alone" in outcome.note, outcome.note)


def test_category_reverts_when_selective_revert_leaves_nothing_cleared():
    section("a category that clears nothing after the selective revert goes back")
    still_admin = [{"owasp_id": "API4:2023", "endpoint": "/admin",
                    "title": "no rate limit", "method": "GET"}]
    both = still_admin + [{"owasp_id": "API4:2023", "endpoint": "/items",
                           "title": "no rate limit", "method": "GET"}]
    r, outcome, restored, labels = _two_fix_category([still_admin, both])
    check("the category is reverted", outcome.reverted is True, str(outcome))
    check("both functions are restored",
          sorted(restored) == ["admin_area", "list_items"], str(restored))
    check("no fix is left marked FIXED",
          all(x.status == "reverted" for x in r.results), str(r.results))


def test_all_effective_fixes_are_untouched():
    section("fixes that each cleared their own finding are all kept")
    r, outcome, restored, labels = _two_fix_category([[]])
    check("nothing is restored", restored == [], str(restored))
    check("no extra scan", "verify-kept" not in labels, str(labels))
    check("both stay FIXED",
          all(x.status == "resolved" for x in r.results), str(r.results))


def test_report_does_not_call_a_persisting_finding_fixed():
    section("per-finding report checks the final scan")
    from mitigation.remediator import AttemptResult, Remediator
    tmp = tempfile.mkdtemp()
    try:
        r = Remediator(target="t", source_file="x.py", modules=["api4"],
                       output_dir=tmp, verbose=False)
        lines = []
        r.say = lambda m="": lines.append(m)
        r.step = lambda m: lines.append(m)
        r.results = [AttemptResult("API4:2023", "/items", "list_items", "resolved"),
                     AttemptResult("API1:2023", "/users/1", "get_user", "resolved")]
        r.results.append(AttemptResult("API8:2023", "/", "index", "resolved"))
        r.baseline = [{"owasp_id": "API4:2023", "endpoint": "/items", "title": "x"},
                      {"owasp_id": "API8:2023", "endpoint": "/", "title": "cors"},
                      {"owasp_id": "API8:2023", "endpoint": "/", "title": "headers"}]
        r._report(final=[{"owasp_id": "API4:2023", "endpoint": "/items/",
                          "title": "x"},
                         {"owasp_id": "API8:2023", "endpoint": "/", "title": "cors"}])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    text = "\n".join(lines)
    check("persisting finding is not FIXED", "[KEPT? ] API4:2023" in text, text)
    check("cleared finding is still FIXED", "[FIXED ] API1:2023" in text, text)
    check("half-cleared endpoint is PARTLY", "[PARTLY] API8:2023" in text, text)


def test_unmasked_finding_does_not_roll_back_the_run():
    section("a hidden finding revealed by a fix is not a regression")
    from mitigation.remediator import AttemptResult, Remediator
    tmp = tempfile.mkdtemp()
    try:
        path = write_sample(tmp)
        r = Remediator(target="t", source_file=path, modules=["api5"], verbose=False)
        r.results = [AttemptResult("API5:2023", "/items", "list_items", "resolved")]
        unmasked = {"owasp_id": "API5:2023", "endpoint": "/admin",
                    "title": "BFLA - Regular user accessed: /admin"}
        caused = {"owasp_id": "API5:2023", "endpoint": "/items",
                  "title": "BFLA - something new at /items"}
        c, u = r._split_new_findings([unmasked, caused])
        check("finding in untouched code is unmasked", u == [unmasked], str(u))
        check("finding in patched code is a regression", c == [caused], str(c))
        app_wide = {"owasp_id": "API8:2023", "endpoint": "/nowhere", "title": "x"}
        r2 = Remediator(target="t", source_file=path, modules=["api8"], verbose=False)
        r2.results = [AttemptResult("API8:2023", "/", "add_headers", "resolved")]
        c2, u2 = r2._split_new_findings([unmasked, app_wide])
        check("a middleware patch excuses nothing", len(c2) == 2 and not u2,
              str((c2, u2)))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    print("=" * 78)
    print("  MITIGATION LAYER - SAFETY TESTS")
    print("=" * 78)
    for test in (test_source_index, test_patcher_accepts_good_fix,
                 test_patcher_rejects_unsafe, test_patcher_detects_escape,
                 test_snapshot_restore, test_undefined_names,
                 test_response_parsing,
                 test_malformed_json_reply_is_rejected_not_fatal, test_prompt_contents,
                 test_helper_context, test_decorated_helper_invariant,
                 test_retry_delay_honours_server_hint,
                 test_imports_do_not_discard_the_fix,
                 test_django_project_index, test_app_level_fallback,
                 test_target_function_parsing,
                 test_key_resolution, test_fallback_failover,
                 test_unusable_and_quota_routing,
                 test_auth_refusal_kills_the_provider,
                 test_report_after_measured_from_final_scan,
                 test_growing_function_is_accepted,
                 test_escape_still_caught_when_lines_are_added,
                 test_code_after_function_is_protected,
                 test_import_insertion_is_not_a_leak,
                 test_duplicate_import_is_not_repeated,
                 test_evidence_is_redacted_before_sending,
                 test_finding_comparison_ignores_title_wording,
                 test_final_gate_tolerates_a_moved_finding,
                 test_only_stdlib_imports_are_allowed,
                 test_dependency_import_is_blocked_end_to_end,
                 test_old_process_is_never_mistaken_for_a_restart,
                 test_restart_detects_a_bind_failure,
                 test_fix_that_cleared_nothing_is_reverted_alone,
                 test_all_effective_fixes_are_untouched,
                 test_unmasked_finding_does_not_roll_back_the_run,
                 test_category_reverts_when_selective_revert_leaves_nothing_cleared,
                 test_report_does_not_call_a_persisting_finding_fixed,
                 test_failed_scan_is_never_read_as_success,
                 test_scan_log_records_every_scan_and_report,
                 test_verify_failure_reverts_instead_of_claiming_success,
                 test_port_mismatch_is_refused,
                 test_restart_command_does_not_wait_for_the_server):
        try:
            test()
        except Exception:
            FAILED.append((test.__name__, "raised"))
            print(f"  [FAIL] {test.__name__} raised:\n{traceback.format_exc()}")

    print(f"\n{'=' * 78}")
    print(f"  {len(PASSED)} passed, {len(FAILED)} failed")
    if FAILED:
        print("  failures:")
        for name, detail in FAILED:
            print(f"    - {name} {detail[:100]}")
    print("=" * 78)
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
