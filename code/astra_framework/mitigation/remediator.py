from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

import requests

from mitigation.consent import PlanItem, ask_plan_approval
from mitigation.groq_client import GroqClient, GroqError
from mitigation.patcher import Patcher, PatchRejected
from mitigation.project_index import ProjectIndex
from mitigation.prompts import MODEL, build_user_prompt
from mitigation.source_index import SourceIndex, SourceSpan

Finding = Dict[str, object]
Fingerprint = Tuple[str, str, str]


APP_LEVEL_CATEGORIES = {"API8:2023", "API9:2023"}


def category_to_module(owasp_id: str) -> str:
    """'API3:2023' -> 'api3'."""
    return str(owasp_id).split(":")[0].strip().lower()


@dataclass
class AttemptResult:
    owasp_id: str
    endpoint: str
    function_name: str
    status: str           
    explanation: str = ""
    diff: str = ""
    error: str = ""
    confidence: str = ""
    module: str = ""
    pass_no: int = 1


@dataclass
class CategoryOutcome:
    owasp_id: str
    module: str
    before: int = 0
    after: int = 0
    cleared: int = 0
    regressions: int = 0
    reverted: bool = False
    note: str = ""
    pass_no: int = 1


@dataclass
class Remediator:
    target: str
    source_file: str
    modules: List[str]
    config: str = "config.yaml"
    output_dir: str = "./reports"
    health_url: str = ""
    restart_cmd: str = ""
    stop_cmd: str = ""
    free_port: int = 0
    login_settle: int = 0
    dry_run: bool = False
    attempts: int = 3
    passes: int = 1
    backup_root: str = "mitigation_backups"
    assume_yes: bool = False
    verbose: bool = True

    client: Optional[GroqClient] = None
    patcher: Optional[Patcher] = None
    project: Optional[ProjectIndex] = None
    _patchers: Dict[str, Patcher] = field(default_factory=dict)
    baseline: List[Finding] = field(default_factory=list)
    results: List[AttemptResult] = field(default_factory=list)
    outcomes: List[CategoryOutcome] = field(default_factory=list)
   
    category_notes: Dict[str, str] = field(default_factory=dict)
    model_dead: bool = False
    current_pass: int = 1
   
    scan_log: List[Dict[str, object]] = field(default_factory=list)



    def say(self, message: str = "") -> None:
        if self.verbose:
            print(message, flush=True)

    def step(self, message: str) -> None:
        self.say(f"\n{'=' * 78}\n  {message}\n{'=' * 78}")

    

    def _build_index(self):
       
        if self.project is not None:
            return ProjectIndex(self.project.root, self.project.urlconfs)
        return SourceIndex(self.source_file)

    @staticmethod
    def _helpers(index, span) -> List[SourceSpan]:
        """Helper spans for a function, whichever index type is in play."""
        if isinstance(index, ProjectIndex):
            return index.helper_spans(span)
        return [h for h in index.helper_spans() if h.name != span.name]

    def _patcher_for(self, span: SourceSpan) -> Patcher:
        path = getattr(span, "file", "") or self.source_file
        if path not in self._patchers:
            self._patchers[path] = Patcher(path, backup_root=self.backup_root)
        return self._patchers[path]

    @property
    def all_patchers(self) -> List[Patcher]:
        found = list(self._patchers.values())
        if self.patcher and self.patcher not in found:
            found.append(self.patcher)
        return found

    def rollback_all(self) -> None:
        for patcher in self.all_patchers:
            patcher.rollback()

    

    def _scan_args(self, modules: List[str]) -> argparse.Namespace:
        """The Namespace cli.main.run_scan expects. ASTRA is not modified."""
        return argparse.Namespace(
            target=self.target, url=None,
            user_a=None, pass_a=None, user_b=None, pass_b=None,
            admin_email=None, admin_pass=None,
            token_field="token", token_header="Authorization",
            token_prefix="Bearer", auth_body=None,
            endpoints_file=None,
            config=self.config, output=self.output_dir,
            modules=modules, skip_ethics=True, breach_validation=False,
            list_targets=False,
        )

    def _report_file_since(self, started: float) -> Optional[str]:
        
        try:
            names = os.listdir(self.output_dir)
        except OSError:
            return None
        hits: List[str] = []
        for name in names:
            if not (name.startswith("astra_report_") and name.endswith(".json")):
                continue
            path = os.path.join(self.output_dir, name)
            try:
                if os.path.getmtime(path) >= started - 1:
                    hits.append(path)
            except OSError:
                continue
        return max(hits, key=os.path.getmtime) if hits else None

    def scan(self, modules: Optional[List[str]] = None, label: str = ""
             ) -> Optional[List[Finding]]:
        
        from cli.main import run_scan  # imported lazily; ASTRA itself is untouched
        chosen = modules or self.modules
        self.say(f"\n  [scan] {'re-' if label else ''}running ASTRA on {self.target} "
                 f"for {', '.join(chosen)}")
        started = time.time()
        entry: Dict[str, object] = {
            "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(started)),
            "label": label or "baseline",
            "modules": list(chosen),
            "report": None,
            "findings": None,
            "status": "ok",
            "note": "",
        }

        def finish(status: str, note: str = "") -> None:
            entry["status"] = status
            entry["note"] = note
            self.scan_log.append(entry)

        try:
            outcome = run_scan(self._scan_args(chosen))
        except SystemExit as exc:
            note = (f"ASTRA exited early (code {exc.code}); most often the "
                    "login endpoint throttled us because the previous scan had "
                    "just used it")
            self.say(f"  [scan] {note}")
            finish("failed", note)
            return None
        except Exception as exc:                       # noqa: BLE001
            note = f"scan failed: {type(exc).__name__}: {exc}"
            self.say(f"  [scan] {note}")
            finish("failed", note)
            return None
        findings: List[Finding] = []
        for module_result in outcome or []:
            findings.extend(module_result.get("findings", []) or [])
        entry["findings"] = len(findings)
        entry["report"] = self._report_file_since(started)
        finish("ok")
        self.say(f"  [scan] {len(findings)} raw finding(s)")
        return findings

    def settle(self) -> None:
        
        if self.login_settle:
            self.say(f"  [settle] waiting {self.login_settle}s for login throttling "
                     "to expire")
            time.sleep(self.login_settle)

    

    @staticmethod
    def fingerprint(finding: Finding) -> Fingerprint:
        return (str(finding.get("owasp_id", "")),
                str(finding.get("endpoint", "")).rstrip("/"),
                str(finding.get("title", "")))

    @staticmethod
    def compare(before: List[Finding], after: List[Finding]) -> Dict[str, int]:
        
        def tally(findings: List[Finding]) -> Dict[Tuple[str, str], int]:
            counts: Dict[Tuple[str, str], int] = {}
            for finding in findings:
                key = (str(finding.get("owasp_id", "")),
                       str(finding.get("endpoint", "")).rstrip("/"))
                counts[key] = counts.get(key, 0) + 1
            return counts

        was, now = tally(before), tally(after)
        cleared = sum(max(0, n - now.get(key, 0)) for key, n in was.items())
        regressions = sum(max(0, n - was.get(key, 0)) for key, n in now.items())
        return {"cleared": cleared, "regressions": regressions,
                "remaining": len(before) - cleared}

    def by_category(self, findings: List[Finding]) -> Dict[str, List[Finding]]:
        grouped: Dict[str, List[Finding]] = {}
        for finding in findings:
            grouped.setdefault(str(finding.get("owasp_id", "unknown")), []).append(finding)
        return grouped

    #plan

    @staticmethod
    def _middleware_spans(index) -> List[SourceSpan]:
        getter = getattr(index, "find_middleware", None)
        if callable(getter):
            return getter()
        if isinstance(index, ProjectIndex):
            out: List[SourceSpan] = []
            for sub in index.files.values():
                out.extend(sub.find_middleware())
            return out
        return []

    def resolve(self, index, finding: Finding) -> Tuple[Optional[SourceSpan], str]:
        """Finding -> (span, note). Never guesses when nothing matches."""
        endpoint = str(finding.get("endpoint", ""))
        method = str(finding.get("method", ""))
        owasp_id = str(finding.get("owasp_id", ""))
        span = index.find_by_route(method, endpoint)
        if span is not None:
            return span, ""
        middleware = self._middleware_spans(index)
        if owasp_id in APP_LEVEL_CATEGORIES and middleware:
            return middleware[0], ("served by the framework, not by a handler; the "
                                   f"HTTP middleware {middleware[0].name}() will "
                                   "intercept it")
        return None, ("no route function serves this endpoint and it is not "
                      "middleware-interceptable; not auto-patched")

    def build_plan(self, findings: List[Finding], index=None) -> List[PlanItem]:
        index = index if index is not None else self._build_index()
        items: List[PlanItem] = []
        for finding in findings:
            span, note = self.resolve(index, finding)
            items.append(PlanItem(
                owasp_id=str(finding.get("owasp_id", "")),
                title=str(finding.get("title", "")),
                severity=str(finding.get("severity", "")),
                endpoint=str(finding.get("endpoint", "")),
                method=str(finding.get("method", "")),
                function_name=span.name if span else None,
                target_file=(getattr(span, "file", "") or self.source_file) if span
                            else self.source_file,
                reason_if_skipped=note,
            ))
        return items

    # restart

    def _run(self, command: str, timeout: int = 120) -> Tuple[int, str]:
       
        self.say(f"  [restart] $ {command}")
        scratch = tempfile.mkdtemp(prefix="astra_restart_")
        try:
            out_path = os.path.join(scratch, "out.log")
            err_path = os.path.join(scratch, "err.log")
            with open(out_path, "w", encoding="utf-8") as out, \
                    open(err_path, "w", encoding="utf-8") as err:
                try:
                    completed = subprocess.run(
                        command, shell=True, stdout=out, stderr=err,
                        stdin=subprocess.DEVNULL, timeout=timeout,
                       
                        creationflags=(subprocess.CREATE_NEW_PROCESS_GROUP
                                       if sys.platform == "win32" else 0),
                    )
                except subprocess.TimeoutExpired:
                    return 1, "command timed out"
            output = ""
            for path in (out_path, err_path):
                try:
                    with open(path, "r", encoding="utf-8", errors="replace") as h:
                        output += h.read()
                except OSError:
                    pass
        finally:
            
            shutil.rmtree(scratch, ignore_errors=True)
        self.say(f"  [restart] exit {completed.returncode}"
                 + (f" - {output.strip()[:200]}" if output.strip() else ""))
        return completed.returncode, output

    def _listener_pids(self, port: int) -> set:
        
        found = set()
        try:
            raw = subprocess.run(["netstat", "-ano", "-p", "TCP"],
                                 capture_output=True, text=True, timeout=30).stdout
        except (subprocess.TimeoutExpired, OSError):
            return found
        for line in raw.splitlines():
            if f":{port}" not in line or "LISTENING" not in line.upper():
                continue
            parts = line.split()
            if parts and parts[-1].isdigit():
                found.add(int(parts[-1]))
        return found

    def _free_port(self) -> set:
        
        if not self.free_port:
            return set()
        killed = set()
        for pid in sorted(self._listener_pids(self.free_port)):
            self.say(f"  [port] killing PID {pid} holding {self.free_port}")
            try:
                if sys.platform == "win32":
                    subprocess.run(["taskkill", "/F", "/PID", str(pid)],
                                   capture_output=True, text=True, timeout=30)
                else:
                    subprocess.run(["kill", "-9", str(pid)],
                                   capture_output=True, text=True, timeout=30)
                killed.add(pid)
            except (subprocess.TimeoutExpired, OSError) as exc:
                self.say(f"  [port] could not kill PID {pid}: {exc}")

        
        deadline = time.time() + 30
        while time.time() < deadline and self._listener_pids(self.free_port):
            time.sleep(0.5)
        if self._listener_pids(self.free_port):
            self.say(f"  [port] {self.free_port} is STILL held after 30s")
        else:
            self.say(f"  [port] {self.free_port} released")
        return killed

    def wait_healthy(self, timeout: int = 45) -> bool:
        if not self.health_url:
            return True
        deadline = time.time() + timeout
        self.say(f"  [health] waiting for {self.health_url}")
        while time.time() < deadline:
            try:
                response = requests.get(self.health_url, timeout=5)
                if response.status_code < 500:
                    self.say(f"  [health] up (HTTP {response.status_code})")
                    return True
            except requests.RequestException:
                pass
            time.sleep(1.0)
        self.say("  [health] FAILED - the application did not come back up")
        return False

    def restart(self) -> bool:
        
        before = self._free_port() if self.free_port else set()
        if self.stop_cmd:
            self._run(self.stop_cmd)
        if self.restart_cmd:
            code, output = self._run(self.restart_cmd)
            if code != 0:
                self.say(f"  [restart] start command failed (exit {code})")
                return False
            if "address already in use" in output or "10048" in output:
                self.say("  [restart] the new process could NOT bind - "
                         "something is still holding the port")
                return False
        if not self.wait_healthy():
            return False

        if self.free_port:
            after = self._listener_pids(self.free_port)
            if not after:
                self.say(f"  [restart] nothing is listening on {self.free_port}; "
                         "the application did not start")
                return False
            survivors = before & after
            if survivors and not (after - before):
                self.say(f"  [restart] PID {sorted(survivors)} survived the kill and "
                         f"is still serving {self.free_port}; the old process would "
                         "have been verified instead of the new one")
                return False
            self.say(f"  [restart] new process confirmed listening on "
                     f"{self.free_port} (pid {sorted(after)})")
        return True

    #applying

    def apply_finding(self, finding: Finding, index) -> Tuple[AttemptResult, Optional[Tuple]]:
      
        owasp_id = str(finding.get("owasp_id", ""))
        endpoint = str(finding.get("endpoint", ""))
        span, note = self.resolve(index, finding)
        if span is None:
            return AttemptResult(owasp_id, endpoint, "", "no-function", error=note,
                                 module=category_to_module(owasp_id),
                                 pass_no=self.current_pass), None

        patcher = self._patcher_for(span)
        pre_patch_text = patcher.snapshot()
        source = index.original_slice(span)
        related = [(h.name, h.kind, index.original_slice(h))
                   for h in self._helpers(index, span)[:4]]
        undo = (patcher.target_file, span.name, source)

        self.say(f"\n  [fix] {owasp_id} {finding.get('title','')}")
        self.say(f"        -> {span.name}()  "
                 f"[{os.path.basename(patcher.target_file)}:{span.decorator_start}-{span.end}]")

        if self.client is None:
            return (AttemptResult(owasp_id, endpoint, span.name, "rejected",
                                  error="no model client is configured",
                                  module=category_to_module(owasp_id),
                                  pass_no=self.current_pass), None)

        if self.client.unusable:
            
            self.model_dead = True
            return (AttemptResult(owasp_id, endpoint, span.name, "rejected",
                                  error="no working model provider remains; "
                                        "run stopped before this finding",
                                  module=category_to_module(owasp_id),
                                  pass_no=self.current_pass), None)

        last_error = ""
        middleware_names = {m.name for m in self._middleware_spans(index)}
        shared_note = ""
        if span.name in middleware_names or any(n in middleware_names for n, _k, _s in related):
            shared_note = ("The HTTP middleware is SHARED by many fixes. Keep every "
                           "security check it already contains (authentication, role "
                           "checks, path allowlists, CORS and header rules) exactly as "
                           "written and only ADD what this finding needs. Never remove "
                           "an existing check.")
        for attempt in range(1, self.attempts + 1):
            extra = ""
            if shared_note:
                extra = shared_note
            previous = self.category_notes.get(owasp_id, "")
            if previous:
                
                extra = (extra + " " if extra else "") + previous
            if attempt > 1 and last_error:
               
                extra = (extra + " " if extra else "") + (
                    "Your previous reply was REJECTED: " + last_error + ". Return the "
                    "COMPLETE function again as valid Python. Balance every bracket, "
                    "keep the same decorator, name and parameters, and keep it simple.")
            try:
                fix = self.client.complete_fix(
                    build_user_prompt(finding, source, extra, related)
                )
            except GroqError as exc:
                last_error = f"model call failed: {exc}"
                self.say(f"        attempt {attempt}: {last_error}")
                if self.client.unusable:
                    self.model_dead = True
                    self.say("        no working model provider remains - stopping "
                             "this run cleanly; nothing is left half-patched")
                    break
                continue

            target = span
            if fix.target_function and fix.target_function != span.name:
                alternative = index.find_function(fix.target_function)
                allowed = {span.name} | {name for name, _k, _s in related}
                if alternative is None or alternative.name not in allowed:
                    last_error = (f"the model patched {fix.target_function!r}, which is "
                                  "not an offered editable function")
                    self.say(f"        attempt {attempt} REJECTED: {last_error}")
                    continue
                self.say(f"        model retargeted {span.name}() -> {alternative.name}()")
                target = alternative
                undo = (patcher.target_file, target.name,
                        index.original_slice(target))

            try:
                outcome = patcher.apply(target, fix.function_code, fix.imports_to_add)
            except PatchRejected as exc:
                outcome, last_error = None, str(exc)

            if outcome is None or not outcome.applied:
                reason = last_error if outcome is None else outcome.reason
                self.say(f"        attempt {attempt} REJECTED: {reason}")
                continue

            index = self._build_index()
            leak = patcher.verify_surrounding_untouched(
                pre_patch_text, target, outcome.notes)
            if leak:
                patcher.restore_function(target.name, source)
                last_error = f"the edit escaped its function: {leak}"
                self.say(f"        attempt {attempt} REJECTED: {last_error}")
                continue

            self.say(f"        applied ({fix.confidence} confidence)")
            if fix.explanation:
                self.say(f"        model: {' '.join(fix.explanation.split())[:200]}")
            return (AttemptResult(owasp_id, endpoint, target.name, "resolved",
                                  explanation=fix.explanation, diff=outcome.diff,
                                  confidence=fix.confidence,
                                  module=category_to_module(owasp_id),
                                  pass_no=self.current_pass), undo)

        return (AttemptResult(owasp_id, endpoint, span.name, "rejected", error=last_error,
                              module=category_to_module(owasp_id),
                              pass_no=self.current_pass), None)

    

    def process_category(self, category: str, findings: List[Finding], index,
                         before: Optional[List[Finding]] = None) -> CategoryOutcome:
        
        module = category_to_module(category)
        outcome = CategoryOutcome(owasp_id=category, module=module,
                                  before=len(findings), pass_no=self.current_pass)
        self.step(f"{category}  ({module})  -  {len(findings)} finding(s)"
                  + (f"  [pass {self.current_pass}]" if self.current_pass > 1 else ""))
        self.say(f"  module for verification: {module}")

        applied: List[AttemptResult] = []
        undos: List[Tuple] = []
        seen_targets = set()
        # function -> every (category, endpoint) of this category it serves,
        # so each kept fix can later be held to its OWN findings
        served: Dict[Tuple, set] = {}
        applied_keys: List[Tuple] = []
        for finding in findings:
            span, _note = self.resolve(index, finding)
            key = (getattr(span, "file", ""), span.name) if span else None
            if key is not None:
                served.setdefault(key, set()).add(
                    (category, str(finding.get("endpoint", "")).rstrip("/")))
            if key is not None and key in seen_targets:
                self.say(f"  [skip] {finding.get('endpoint')} already targets "
                         f"{span.name}() - patching it once per category")
                continue
            result, undo = self.apply_finding(finding, index)
            self.results.append(result)
            index = self._build_index()
            if self.model_dead:
                break
            if undo and result.status == "resolved":
                seen_targets.add(key)
                applied.append(result)
                undos.append(undo)
                applied_keys.append(key)

        if not applied:
            outcome.note = ("run stopped: the model provider is unavailable"
                            if self.model_dead else "no fix was applicable")
            self.outcomes.append(outcome)
            return outcome

        if self.dry_run:
            outcome.after = 0
            outcome.cleared = len(applied)
            outcome.note = "dry run - not verified"
            self.outcomes.append(outcome)
            return outcome

        if not self.restart():
            self._revert(undos)
            for item in applied:
                item.status = "reverted"
                item.error = "app failed to restart/health-check; reverted"
            self.restart()
            outcome.reverted = True
            outcome.note = "app failed to restart/health-check; all changes reverted"
            self.outcomes.append(outcome)
            return outcome

        self.settle()
        after_findings = self.scan(modules=[module], label="verify")
        if after_findings is None:
            self.say(f"  [verify] {category}: scan did not complete - reverting "
                     "rather than assuming success")
            self._revert(undos)
            for item in applied:
                item.status = "reverted"
                item.error = ("verification scan could not complete (e.g. the "
                              "patched app rejected the scanner's login); reverted")
            self.restart()
            outcome.reverted = True
            outcome.note = "verification scan could not complete"
            self.outcomes.append(outcome)
            return outcome

        after = [f for f in after_findings
                 if str(f.get("owasp_id", "")) == category]
        outcome.after = len(after)
        full_before = [f for f in (before if before is not None else self.baseline)
                       if str(f.get("owasp_id", "")) == category] or findings
        after = self._stable_after(module, category, after, full_before)
        outcome.after = len(after)
        delta = self.compare(full_before, after)
        delta["regressions"] = self._true_regressions(full_before, after, delta)
        outcome.cleared = delta["cleared"]
        outcome.regressions = delta["regressions"]

        if outcome.cleared == 0 or outcome.regressions:
            reasons = []
            if outcome.cleared == 0:
                reasons.append("no finding in this category was cleared")
            if outcome.regressions:
                reasons.append(f"{outcome.regressions} new finding(s) appeared")
            self.say(f"  [verify] {category}: {outcome.cleared} cleared, "
                     f"{outcome.regressions} new ({'; '.join(reasons)})")
            remaining_undos = undos
            partial_kept = False
            if outcome.cleared > 0 and outcome.regressions:
                
                kept = self._try_partial_revert(module, category, undos, applied,
                                                full_before, after)
                if kept is not None:
                    remaining_undos = kept
                    partial_kept = True
                    reasons = ["kept after the fix most likely responsible for "
                               "the new finding was reverted alone"]
            if partial_kept:
                outcome.regressions = 0
                outcome.note = "; ".join(reasons)
                self.say(f"  [verify] {category}: {outcome.cleared}/{outcome.before} "
                         "cleared after the partial revert - keeping the fixes")
                self.category_notes.pop(category, None)
            else:
                self.say(f"  [verify] {category}: REVERTING ({'; '.join(reasons)})")
                self._revert(remaining_undos)
                for item in applied:
                    item.status = "reverted"
                self.restart()
                outcome.reverted = True
                outcome.note = "; ".join(reasons)
                
                self.category_notes[category] = (
                    "A previous fix for this category was applied and then "
                    "REVERTED, because: " + "; ".join(reasons) + ". Take a "
                    "different, more conservative approach: fix ONLY the "
                    "reported defect, do not alter behaviour for legitimate "
                    "requests, and keep every response field and status code "
                    "the route had before.")
        else:
            self.say(f"  [verify] {category}: {outcome.cleared}/{outcome.before} cleared, "
                     "0 new - keeping the fixes that cleared their own finding(s)")
            self.category_notes.pop(category, None)
            self._prune_ineffective(module, category, applied, undos,
                                    [served.get(k, set()) for k in applied_keys],
                                    full_before, after, outcome)

        self.outcomes.append(outcome)
        return outcome

    def _prune_ineffective(self, module: str, category: str,
                           applied: List[AttemptResult], undos: List[Tuple],
                           targets: List[set], full_before: List[Finding],
                           after: List[Finding], outcome: CategoryOutcome) -> None:
        """A category is kept when at least one of its findings cleared, but
        every fix in it must earn its place: a patched function none of whose
        own findings cleared changed code without any verified effect, so it
        is restored on its own and the rest stay."""
        def key(f: Finding) -> Tuple[str, str]:
            return (str(f.get("owasp_id", "")), str(f.get("endpoint", "")).rstrip("/"))

        was: Dict[Tuple[str, str], int] = {}
        for finding in full_before:
            was[key(finding)] = was.get(key(finding), 0) + 1
        now: Dict[Tuple[str, str], int] = {}
        for finding in after:
            now[key(finding)] = now.get(key(finding), 0) + 1

        drop = [i for i, wanted in enumerate(targets)
                if wanted and not any(now.get(k, 0) < was.get(k, 0) for k in wanted)]
        if not drop:
            return
        for i in drop:
            path, name, original = undos[i]
            patcher = self._patchers.get(path)
            if patcher is None or not patcher.restore_function(name, original):
                self.say(f"  [verify] {category}: could not restore {name}() alone; "
                         "it stays, marked as not verified")
                applied[i].status = "unverified"
                applied[i].error = ("kept with its category, but its own finding(s) "
                                    "did not clear")
                continue
            applied[i].status = "reverted"
            applied[i].error = ("reverted alone: its own finding(s) did not clear "
                                "although other fixes in the category did")
            self.say(f"  [verify] {category}: {name}() did not clear its own "
                     "finding(s) - restored alone, the other fix(es) stay")
        if not self.restart():
            self.say(f"  [verify] {category}: restart after the selective revert "
                     "failed - reverting the whole category")
            self._revert(undos)
            for item in applied:
                item.status = "reverted"
            self.restart()
            outcome.reverted = True
            outcome.note = "restart failed after a selective revert"
            return
        self.settle()
        again = self.scan(modules=[module], label="verify-kept")
        if again is None:
            outcome.note = ("selective revert applied; confirmation scan did not "
                            "complete - the final scan is authoritative")
            return
        after2 = [f for f in again if str(f.get("owasp_id", "")) == category]
        delta2 = self.compare(full_before, after2)
        new2 = self._true_regressions(full_before, after2, delta2)
        outcome.after = len(after2)
        outcome.cleared = delta2["cleared"]
        outcome.regressions = new2
        if delta2["cleared"] == 0 or new2:
            why = ("nothing in this category is cleared any more"
                   if delta2["cleared"] == 0 else f"{new2} new finding(s) appeared")
            self.say(f"  [verify] {category}: after the selective revert {why} - "
                     "REVERTING the rest of the category")
            keep = [u for i, u in enumerate(undos) if i not in drop]
            self._revert(keep)
            for i, item in enumerate(applied):
                if i not in drop:
                    item.status = "reverted"
                    item.error = "reverted with its category: " + why
            self.restart()
            outcome.reverted = True
            outcome.note = why
            return
        outcome.note = (f"{len(drop)} fix(es) with no effect of their own were "
                        "reverted alone")
        self.say(f"  [verify] {category}: after the selective revert "
                 f"{delta2['cleared']}/{outcome.before} cleared, {new2} new")

    @staticmethod
    def _new_findings(before: List[Finding], after: List[Finding]) -> List[Finding]:
        
        titles = {str(f.get("title", "")) for f in before}
        was = {(str(f.get("owasp_id", "")), str(f.get("endpoint", "")).rstrip("/"))
               for f in before}
        return [f for f in after
                if (str(f.get("owasp_id", "")), str(f.get("endpoint", "")).rstrip("/"))
                not in was
                and str(f.get("title", "")) not in titles]

    def _try_partial_revert(self, module: str, category: str, undos: List[Tuple],
                            applied: List[AttemptResult], full_before: List[Finding],
                            after_findings: List[Finding]) -> Optional[List[Tuple]]:
        
        new_ones = self._new_findings(full_before, after_findings)
        if not new_ones or len(applied) < 2:
            return None
        new_endpoints = {str(f.get("endpoint", "")).rstrip("/") for f in new_ones}
        candidate = len(applied) - 1
        for i, result in enumerate(applied):
            if str(result.endpoint).rstrip("/") in new_endpoints:
                candidate = i
                break
        culprit = applied[candidate]
        path, name, original = undos[candidate]
        self.say(f"  [verify] {category}: trying a partial revert - only "
                 f"{name}() goes, the other {len(applied) - 1} fix(es) stay")
        patcher = self._patchers.get(path)
        if patcher is None or not patcher.restore_function(name, original):
            self.say(f"  [verify] {category}: could not restore {name}() alone")
            return None
        culprit.status = "reverted"
        culprit.error = ("reverted alone: plausibly caused new finding(s) at "
                         + ", ".join(sorted(new_endpoints)))
        if not self.restart():
            return None
        self.settle()
        again = self.scan(modules=[module], label="verify-partial")
        if again is None:
            return None
        after2 = [f for f in again if str(f.get("owasp_id", "")) == category]
        after2 = self._stable_after(module, category, after2, full_before)
        delta2 = self.compare(full_before, after2)
        if delta2["cleared"] > 0 and not self._true_regressions(full_before, after2, delta2):
            self.say(f"  [verify] {category}: the new finding is gone with only "
                     f"{name}() reverted - the other fixes stay")
            return [u for i, u in enumerate(undos) if i != candidate]
        self.say(f"  [verify] {category}: the new finding survived the partial "
                 "revert - the whole category goes back")
        return None

    def _stable_after(self, module: str, category: str, after: List[Finding],
                      before: List[Finding]) -> List[Finding]:
        
        if self.compare(before, after)["cleared"] > 0:
            return after
        self.settle()
        again = self.scan(modules=[module], label="verify-2")
        if again is None:
            return after
        second = {self.fingerprint(f) for f in again
                  if str(f.get("owasp_id", "")) == category}
        stable = [f for f in after if self.fingerprint(f) in second]
        self.say(f"  [verify] {category}: {len(after)} -> {len(stable)} finding(s) "
                 "present in both scans")
        return stable

    def _split_new_findings(self, new_findings: List[Finding]
                            ) -> Tuple[List[Finding], List[Finding]]:
        """Separate new findings a patch could have caused from ones it could not.

        A patch replaces exactly one function. A new finding at an endpoint
        served by a function no kept patch touched cannot have been caused by
        a patch: it was already there, hidden because a scanner check stops at
        its first hit (e.g. crAPI's mechanic endpoints). If a kept patch is
        middleware, every endpoint is affected, so nothing is excused."""
        patched = {r.function_name for r in self.results
                   if r.status in ("resolved", "unverified")}
        if not new_findings or not patched:
            return list(new_findings), []
        try:
            index = self._build_index()
        except Exception:
            return list(new_findings), []
        middleware = {m.name for m in self._middleware_spans(index)}
        if patched & middleware:
            return list(new_findings), []
        caused, unmasked = [], []
        for finding in new_findings:
            span, _note = self.resolve(index, finding)
            if span is not None and span.name in patched:
                caused.append(finding)
            elif span is None and str(finding.get("owasp_id", "")) in APP_LEVEL_CATEGORIES:
                caused.append(finding)  
            else:
                unmasked.append(finding)
        return caused, unmasked

    @staticmethod
    def _true_regressions(before: List[Finding], after: List[Finding],
                          delta: Dict[str, int]) -> int:
        
        return len(Remediator._new_findings(before, after))

    def _revert(self, undos: List[Tuple]) -> None:
        for path, name, original in reversed(undos):
            patcher = self._patchers.get(path)
            if patcher is not None and patcher.restore_function(name, original):
                self.say(f"  [revert] {name}() restored in "
                         f"{os.path.basename(path)}")

   

    def run(self) -> int:
        self.step("PHASE 1  -  BASELINE SCAN (existing ASTRA framework)")
        self.baseline = self.scan()
        if self.baseline is None:
            self.say("\n  The baseline scan could not complete. Nothing has been "
                     "changed; stop and fix the target first.")
            return 2
        if not self.baseline:
            self.say("\n  No findings. Nothing to mitigate.")
            return 0

        self.step("PHASE 2  -  PLAN")
        index = self._build_index()
        items = self.build_plan(self.baseline, index)
        self.say(f"\n  {len(items)} finding(s) from the baseline scan.")
        for category, found in sorted(self.by_category(self.baseline).items()):
            self.say(f"    {category}: {len(found)}")
        patchable = [i for i in items if i.function_name]
        self.say(f"    {len(patchable)}/{len(items)} resolvable to a source function")

        self.step("PHASE 3  -  CONSENT")
        if not self.assume_yes and not sys.stdin.isatty():
            self.say("\n  Not attached to a terminal and --yes was not supplied.")
            self.say("  Re-run with --yes to pre-approve, or use --plan-only to preview.")
            return 2
        approved = ask_plan_approval(items, self.target,
                                     MODEL if self.client is None else self.client.model,
                                     assume_yes=self.assume_yes)
        if not approved:
            return 2

        chosen: List[Finding] = []
        for number, finding in enumerate(self.baseline, 1):
            if number in approved and items[number - 1].function_name:
                chosen.append(finding)
        self.say(f"  {len(chosen)} finding(s) approved across "
                 f"{len(self.by_category(chosen))} category(ies)")

        self.step("PHASE 4  -  APPLY AND VERIFY, ONE CATEGORY AT A TIME")
        if self.dry_run:
            self.say("  Dry run: patches are written but never verified.")
        
        passes = 1 if self.dry_run else self.passes
        pending: Dict[str, List[Finding]] = self.by_category(chosen)
        for self.current_pass in range(1, passes + 1):
            if passes > 1:
                self.step(f"PASS {self.current_pass} of {passes}")
            if self.current_pass > 1:
                self.settle()
                rescan = self.scan(label=f"pass{self.current_pass}-check")
                if rescan is None:
                    self.say("  [pass] the re-scan could not complete - stopping "
                             "rather than guessing what remains")
                    break
                still_there = {(str(f.get("owasp_id", "")),
                                str(f.get("endpoint", "")).rstrip("/"))
                               for f in rescan}
                failed = {(r.owasp_id, str(r.endpoint).rstrip("/"))
                          for r in self.results
                          if r.status in ("rejected", "reverted")}
                pending = {}
                for finding in chosen:
                    key = (str(finding.get("owasp_id", "")),
                           str(finding.get("endpoint", "")).rstrip("/"))
                    if key in still_there and key in failed:
                        pending.setdefault(str(finding.get("owasp_id", "")),
                                           []).append(finding)
                if not pending:
                    self.say("  [pass] nothing remains that a retry could fix")
                    break
                total = sum(len(v) for v in pending.values())
                self.say(f"  [pass] {total} finding(s) remain across "
                         f"{len(pending)} category(ies); retrying with the "
                         "previous failure as feedback")
            for category in sorted(pending):
                self.process_category(
                    category, pending[category], self._build_index(),
                    before=(pending[category] if self.current_pass > 1 else None))
                if self.model_dead:
                    break
            if self.model_dead:
                self.say("\n  The model provider is out of quota (or failed "
                         "repeatedly) and no fallback is alive. Stopping: applied "
                         "fixes stay verified below, remaining findings are left "
                         "untouched.")
                break

        if self.dry_run:
            self._report()
            return 0

        self.step("PHASE 5  -  FINAL FULL SCAN")
        self.settle()   # the previous scan just used the login endpoint
        final = self.scan(label="final")
        if final is None:
            self.say("\n  The final scan could not complete, so the result of this "
                     "run is UNKNOWN. Reverting everything: an unverified patch is "
                     "not a fix.")
            self.rollback_all()
            self.restart()
            self._report()
            return 1
        delta = self.compare(self.baseline, final)
        
        new_findings = self._new_findings(self.baseline, final)
        caused, unmasked = self._split_new_findings(new_findings)
        delta["regressions"] = len(caused)
        before = {self.fingerprint(f) for f in self.baseline}
        after = {self.fingerprint(f) for f in final}
        regressions = {self.fingerprint(f) for f in caused}
        moved = (after - before) - {self.fingerprint(f) for f in new_findings}
        self.say(f"\n  before   : {len(self.baseline)} finding(s)")
        self.say(f"  after    : {len(final)} finding(s)")
        self.say(f"  cleared  : {delta['cleared']}")
        self.say(f"  remain   : {delta['remaining']}")
        self.say(f"  moved    : {len(moved)} (same weakness at a new endpoint)")
        self.say(f"  unmasked : {len(unmasked)} (already there, hidden behind a now-"
                 "fixed finding; served by code no patch touched)")
        for finding in unmasked:
            self.say(f"           {self.fingerprint(finding)}")
        self.say(f"  NEW      : {delta['regressions']}")

        if delta["regressions"]:
            self.say("\n  Rolling everything back - the run made the target worse.")
            for signature in sorted(regressions):
                self.say(f"           {signature}")
            self.rollback_all()
            for result in self.results:
                if result.status in ("resolved", "unverified"):
                    result.status = "reverted"
                    result.error = ("rolled back with the whole run: the final "
                                    "scan found a new weakness in patched code")
            self.restart()
            self._report()
            return 1

        self._report(final=final)
        return 0

    # report

    def _report(self, final: Optional[List[Finding]] = None) -> str:
        stamp = time.strftime("%Y%m%d_%H%M%S")
        os.makedirs(self.output_dir, exist_ok=True)
        path = os.path.join(self.output_dir, f"mitigation_{self.target}_{stamp}.json")
        outcomes = [o.__dict__ for o in self.outcomes]
        if final is not None:
            
            counts: Dict[str, int] = {}
            for finding in final:
                cid = str(finding.get("owasp_id", ""))
                counts[cid] = counts.get(cid, 0) + 1
            for row in outcomes:
                row["after"] = counts.get(row["owasp_id"], 0)
        payload = {
            "target": self.target,
            "source_file": self.source_file,
            "model": self.client.model if self.client else MODEL,
            "dry_run": self.dry_run,
            "passes_planned": self.passes,
            "model_dead": self.model_dead,
            "baseline_findings": len(self.baseline),
            "scans_performed": len(self.scan_log),
            "scan_log": self.scan_log,
            "categories": outcomes,
            "results": [r.__dict__ for r in self.results],
            "api_usage": self.client.summary() if self.client else "no model calls",
        }
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, default=str)

        self.step(f"SCAN LOG  -  {len(self.scan_log)} scan(s) this run, "
                  "oldest first")
        for number, entry in enumerate(self.scan_log, 1):
            modules = ", ".join(entry["modules"]) if entry["modules"] else "all"
            findings = (str(entry["findings"])
                        if entry["findings"] is not None else "-")
            report = entry["report"] or "- none (scan did not complete) -"
            self.say(f"  {number:>2}. [{entry['status']:<6}] {entry['time']}  "
                     f"{str(entry['label']):<14} modules: {modules}")
            self.say(f"      findings: {findings}   report: {report}"
                     + (f"   ({entry['note']})" if entry["note"] else ""))
        saved = sum(1 for e in self.scan_log if e["report"])
        self.say(f"\n  {saved} of {len(self.scan_log)} scan(s) saved a report "
                 "file; the list above is also in the JSON.")

        self.step("SUMMARY BY CATEGORY")
        for outcome in self.outcomes:
            mark = "REVERTED" if outcome.reverted else "KEPT   "
            suffix = (f"  [pass {outcome.pass_no}]" if outcome.pass_no > 1 else "")
            self.say(f"  [{mark}] {outcome.owasp_id:<10} "
                     f"cleared {outcome.cleared}/{outcome.before}  "
                     f"new {outcome.regressions}{suffix}"
                     + (f"   ({outcome.note})" if outcome.note else ""))

        if self.model_dead:
            self.say("\n  NOTE: the run ended early - no working model provider "
                     "remained (quota used up, no fallback). Findings not shown "
                     "as FIXED were left untouched; re-run after the quota "
                     "resets or with a fallback key.")

        self.step("PER-FINDING RESULTS")
        def count(findings):
            tally: Dict[Tuple[str, str], int] = {}
            for f in findings or []:
                k = (str(f.get("owasp_id", "")), str(f.get("endpoint", "")).rstrip("/"))
                tally[k] = tally.get(k, 0) + 1
            return tally
        still = count(final) if final is not None else {}
        was = count(self.baseline)
        for result in self.results:
            mark = {"resolved": "FIXED ", "rejected": "REJECT",
                    "no-function": "SKIP  ", "reverted": "REVERT",
                    "unverified": "KEPT? "}.get(result.status, "?????")
            k = (result.owasp_id, str(result.endpoint).rstrip("/"))
            if mark == "FIXED " and still.get(k, 0):
                if still[k] < was.get(k, 0):
                    mark = "PARTLY"
                    if not result.error:
                        result.error = (f"{was[k] - still[k]} of {was[k]} finding(s) "
                                        "at this endpoint cleared; the rest remain")
                else:
                    mark = "KEPT? "
                    if not result.error:
                        result.error = ("patch kept, but the final scan still reports "
                                        "this finding - not counted as fixed")
            self.say(f"  [{mark}] {result.owasp_id:<10} "
                     f"{result.function_name or result.endpoint}")
            if result.error:
                self.say(f"            {result.error[:150]}")

        self.say("\n  FIXED = the finding is gone in the final scan; KEPT? = the "
                 "patch is in place but the final scan still reports it")
        self.say(f"\n  report: {path}")
        for patcher in self.all_patchers:
            if patcher.backup_file:
                self.say(f"  backup: {patcher.backup_file}")
        return path
