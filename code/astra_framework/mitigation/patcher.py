from __future__ import annotations

import ast
import builtins
import difflib
import os
import shutil
import sys
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

from mitigation.source_index import (SourceIndex, SourceSpan, insert_imports,
                                     module_names_of)

BUILTIN_NAMES = set(dir(builtins))


class PatchRejected(Exception):
    """The candidate fix is unsafe to apply. Message explains why."""


@dataclass
class PatchResult:
    applied: bool
    path: str
    span_name: str
    diff: str = ""
    backup_path: Optional[str] = None
    reason: str = ""
    notes: List[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.applied



def _bound_names(node: ast.AST) -> Set[str]:
    """Every name bound inside this scope (args, assignments, loops, withs...)."""
    bound: Set[str] = set()
    for child in ast.walk(node):
        if isinstance(child, ast.arg):
            bound.add(child.arg)
        elif isinstance(child, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
            for target in ([*child.targets] if isinstance(child, ast.Assign) else [child.target]):
                for sub in ast.walk(target):
                    if isinstance(sub, ast.Name):
                        bound.add(sub.id)
        elif isinstance(child, (ast.For, ast.AsyncFor)):
            for sub in ast.walk(child.target):
                if isinstance(sub, ast.Name):
                    bound.add(sub.id)
        elif isinstance(child, (ast.With, ast.AsyncWith)):
            for item in child.items:
                if item.optional_vars is not None:
                    for sub in ast.walk(item.optional_vars):
                        if isinstance(sub, ast.Name):
                            bound.add(sub.id)
        elif isinstance(child, ast.ExceptHandler) and child.name:
            bound.add(child.name)
        elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound.add(child.name)
        elif isinstance(child, (ast.Import, ast.ImportFrom)):
            for alias in child.names:
                bound.add(alias.asname or alias.name.split(".")[0])
        elif isinstance(child, ast.comprehension):
            for sub in ast.walk(child.target):
                if isinstance(sub, ast.Name):
                    bound.add(sub.id)
        elif isinstance(child, ast.NamedExpr) and isinstance(child.target, ast.Name):
            bound.add(child.target.id)
    return bound


def undefined_names(function_node: ast.AST, module_names: Set[str]) -> List[str]:
    
    allowed = BUILTIN_NAMES | module_names | _bound_names(function_node)
    used: Set[str] = set()
    for child in ast.walk(function_node):
        if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Load):
            used.add(child.id)
    return sorted(used - allowed)


def _function_node(tree: ast.Module, name: str) -> Optional[ast.AST]:
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return node
    return None



def _parse_snippet(new_code: str, indent: str) -> ast.Module:
    """Parse the candidate function, de-indenting first so top-level parse works."""
    body = new_code.rstrip("\n")
    if not body.strip():
        raise PatchRejected("the model returned empty code")
    try:
        return ast.parse(body)
    except SyntaxError:
        pass
    
    dedented = "\n".join(line[len(indent):] if line.startswith(indent) else line
                         for line in body.splitlines())
    try:
        return ast.parse(dedented)
    except SyntaxError as exc:
        raise PatchRejected(f"generated code is not valid Python (line {exc.lineno}: {exc.msg})") from exc


def check_invariants(original: SourceSpan, new_code: str) -> ast.Module:
    """Reject anything that would change the app's shape."""
    tree = _parse_snippet(new_code, original.indent)

    functions = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    if not functions:
        raise PatchRejected("no function definition found in the generated code")
    if len(functions) > 1:
        raise PatchRejected(f"generated {len(functions)} top-level functions; exactly one is allowed")
    new_fn = functions[0]

    if new_fn.name != original.name:
        raise PatchRejected(
            f"function name changed ({original.name!r} -> {new_fn.name!r}); "
            "the framework and other code may reference it"
        )

    new_sig = SourceIndex._signature_text(new_fn)
    if new_sig != original.signature:
        raise PatchRejected(
            f"parameter list changed ({original.signature} -> {new_sig}); "
            "FastAPI binds path and query parameters by name, so this breaks routing"
        )

    
    if original.decorator_dumps:
        if len(new_fn.decorator_list) != len(original.decorator_dumps):
            raise PatchRejected(
                f"decorator count changed ({len(original.decorator_dumps)} -> "
                f"{len(new_fn.decorator_list)}); the registration would be altered"
            )
        from mitigation.source_index import _canonical_decorator
        new_dumps = [_canonical_decorator(d) for d in new_fn.decorator_list]
        if sorted(new_dumps) != sorted(original.decorator_dumps):
            label = original.decorator_lines[0].strip() if original.decorator_lines else "decorator"
            raise PatchRejected(
                f"decorator {label!r} is missing or altered; the target would stop "
                f"being registered as {original.kind}"
            )
    return tree


def _route_count(tree: ast.Module) -> int:
    from mitigation.source_index import _decorator_call
    count = 0
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                if _decorator_call(dec)[0] == "route":
                    count += 1
                    break
    return count



def check_imports_allowed(statements: Optional[List[str]],
                          existing_roots: Optional[Set[str]] = None) -> None:
   
    if not statements:
        return
    stdlib = getattr(sys, "stdlib_module_names", None)
    allowed_existing = {r.split(".")[0] for r in (existing_roots or set())}

    def refuse(root: str, statement: str) -> None:
        raise PatchRejected(
            f"'{statement}' would add the {root!r} dependency, which the "
            "application does not already use; only the standard library is "
            "allowed")

    for statement in statements:
        text = statement.strip()
        try:
            tree = ast.parse(text)
        except SyntaxError as exc:
            raise PatchRejected(f"import statement is not valid Python: {exc.msg}")
        nodes = [n for n in ast.walk(tree)
                 if isinstance(n, (ast.Import, ast.ImportFrom))]
        if not nodes:
            raise PatchRejected(f"{text!r} is not an import statement")
        for node in nodes:
            if isinstance(node, ast.ImportFrom):
                if node.level:
                    raise PatchRejected(
                        f"relative import {text!r} is not allowed")
                roots = [(node.module or "").split(".")[0]]
            else:
                roots = [alias.name.split(".")[0] for alias in node.names]
            for root in roots:
                if not root or root in allowed_existing:
                    continue
                if stdlib is not None and root not in stdlib:
                    refuse(root, text)


def _imported_roots(tree: ast.AST) -> Set[str]:
    roots: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            roots.add(node.module.split(".")[0])
    return roots


class Patcher:
    def __init__(self, target_file: str, backup_root: str = "mitigation_backups"):
        self.target_file = os.path.abspath(target_file)
        self.backup_root = os.path.abspath(backup_root)
        self.index = SourceIndex(self.target_file)
        self._last_imports: List[str] = []
        self._original_source = self.index.source
        self._backup_dir: Optional[str] = None

    #  backup

    def _ensure_backup(self, tag: str) -> str:
        if self._backup_dir is None:
            import datetime
            stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            folder = os.path.join(self.backup_root, f"{stamp}_{tag}")
            os.makedirs(folder, exist_ok=True)
            shutil.copy2(self.target_file, os.path.join(folder, os.path.basename(self.target_file)))
            with open(os.path.join(folder, "ORIGINAL_SOURCE.py"), "w", encoding="utf-8") as handle:
                handle.write(self._original_source)
            self._backup_dir = folder
        return self._backup_dir

    @property
    def backup_file(self) -> Optional[str]:
        if self._backup_dir is None:
            return None
        return os.path.join(self._backup_dir, os.path.basename(self.target_file))

    def rollback(self) -> bool:
        """Restore the pristine source. Safe to call more than once."""
        if self._backup_dir is None:
            return False
        saved = os.path.join(self._backup_dir, os.path.basename(self.target_file))
        if not os.path.exists(saved):
            return False
        shutil.copy2(saved, self.target_file)
        
        self.index = SourceIndex(self.target_file)
        return True

   

    def build_candidate(self, span: SourceSpan, new_code: str,
                        extra_imports: Optional[List[str]] = None) -> str:
        """Return the full new file text WITHOUT writing it."""
        check_invariants(span, new_code)
        check_imports_allowed(extra_imports, _imported_roots(self.index.tree))
        original_block = self.index.original_slice(span)
        
        spliced = self.index.source.replace(original_block, new_code.rstrip("\n"), 1)
        if extra_imports:
            added = insert_imports(spliced, extra_imports, return_added=True)
            spliced = added[0]
            self._last_imports = added[1]
        else:
            self._last_imports = []

        try:
            tree = ast.parse(spliced, filename=self.target_file)
        except SyntaxError as exc:
            raise PatchRejected(
                f"the patched file would not parse (line {exc.lineno}: {exc.msg})"
            ) from exc

        before = _route_count(self.index.tree)
        after = _route_count(tree)
        if after < before:
            raise PatchRejected(f"route count would drop from {before} to {after}")

        names = undefined_names(
            _function_node(tree, span.name) or tree,
            module_names_of(tree),
        )
        if names:
            raise PatchRejected(
                "the fix uses names that nothing imports: " + ", ".join(names)
            )
        return spliced

  

    def apply(self, span: SourceSpan, new_code: str,
              extra_imports: Optional[List[str]] = None) -> PatchResult:
        try:
            candidate = self.build_candidate(span, new_code, extra_imports)
        except PatchRejected as exc:
            return PatchResult(False, self.target_file, span.name, reason=str(exc))

        current = self.index.source
        if candidate == current:
            return PatchResult(False, self.target_file, span.name,
                               reason="the generated code is identical to what is already there")

        diff = "\n".join(difflib.unified_diff(
            current.splitlines(), candidate.splitlines(),
            fromfile=f"{os.path.basename(self.target_file)} (current)",
            tofile=f"{os.path.basename(self.target_file)} (fixed)",
            lineterm="", n=3,
        ))

        backup_dir = self._ensure_backup(span.name)
        backup_path = os.path.join(backup_dir, os.path.basename(self.target_file))

        tmp = self.target_file + ".astra_mitigation.tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as handle:
                handle.write(candidate)
            os.replace(tmp, self.target_file)
        except Exception:
            if os.path.exists(tmp):
                os.remove(tmp)
            self.rollback()
            return PatchResult(False, self.target_file, span.name,
                               reason="writing the patched file failed; original restored")

        
        self.index = SourceIndex(self.target_file)
        return PatchResult(True, self.target_file, span.name, diff=diff,
                           backup_path=backup_path,
                           notes=list(self._last_imports))

   

    def snapshot(self) -> str:
        """Current file text, so one failed attempt can be undone on its own."""
        with open(self.target_file, "r", encoding="utf-8") as handle:
            return handle.read()

    def restore(self, text: str) -> None:
        """Put the file back to a previous snapshot and refresh the index."""
        with open(self.target_file, "w", encoding="utf-8") as handle:
            handle.write(text)
        self.index = SourceIndex(self.target_file)

    def restore_function(self, name: str, original_text: str) -> bool:
        
        index = SourceIndex(self.target_file)
        span = index.find_function(name)
        if span is None:
            return False
        current_block = index.original_slice(span)
        if current_block.strip() == original_text.strip():
            return True                      # already pristine
        candidate = index.source.replace(current_block, original_text.rstrip("\n"), 1)
        try:
            ast.parse(candidate, filename=self.target_file)
        except SyntaxError:
            return False
        with open(self.target_file, "w", encoding="utf-8") as handle:
            handle.write(candidate)
        self.index = SourceIndex(self.target_file)
        return True

    def verify_surrounding_untouched(self, snapshot: str, span: SourceSpan,
                                     inserted_imports: Optional[List[str]] = None
                                     ) -> Optional[str]:
       
        before = snapshot.splitlines()
        after = self.index.source.splitlines()

        moved = self.index.find_function(span.name)
        if moved is None and hasattr(self, "_find_qualified"):
            # Django class-based views are named "Class.method", which the
            # plain index cannot see; DjangoPatcher knows how to find them.
            moved = self._find_qualified(self.index, span.name)
        if moved is None:
            return "the patched function is no longer present in the file"

        before_prefix = before[:span.decorator_start - 1]
        before_suffix = before[span.end:]
        after_prefix = after[:moved.decorator_start - 1]
        after_suffix = after[moved.end:]

        allowed = {line.strip() for line in (inserted_imports or []) if line.strip()}
        if allowed:
            before_prefix = [l for l in before_prefix if l.strip() not in allowed]
            after_prefix = [l for l in after_prefix if l.strip() not in allowed]

        if before_prefix != after_prefix:
            return "code before the target function changed"
        if before_suffix != after_suffix:
            return "code after the target function changed"
        return None

    

    def is_pristine(self) -> bool:
        return self.index.source == self._original_source
