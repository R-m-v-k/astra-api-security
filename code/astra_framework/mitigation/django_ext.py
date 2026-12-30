import ast
import os
import re
from typing import Any, List, Optional, Tuple

from mitigation.patcher import (Patcher, PatchRejected, _function_node,
                                 _imported_roots, _parse_snippet, _route_count,
                                 check_imports_allowed, undefined_names)
from mitigation.project_index import ProjectIndex, django_route_to_regex
from mitigation.remediator import AttemptResult, Finding, Remediator
from mitigation.source_index import SourceIndex, SourceSpan, insert_imports, module_names_of

__all__ = ["normalize_endpoint", "DjangoProjectIndex", "DjangoPatcher",
           "DjangoRemediator", "find_cbv_function"]


_RE_NAMED_GROUP = re.compile(r"\(\?P<(\w+)>[^)]*\)")


_PLACEHOLDER = re.compile(r"\{[^{}]+\}")


def normalize_endpoint(endpoint: str) -> str:
    
    cleaned = endpoint.lstrip("^")
    cleaned = cleaned.replace("$", "")
    return _RE_NAMED_GROUP.sub(r"{\1}", cleaned)


def find_cbv_function(tree: ast.Module, qualified: str) -> Optional[ast.AST]:
   
    class_name, _, method_name = qualified.rpartition(".")
    if not class_name:
        return None
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and node.name == class_name:
            for child in node.body:
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) \
                        and child.name == method_name:
                    return child
    return None


class DjangoProjectIndex(ProjectIndex):
   

    def _span_for_view(self, index: SourceIndex, target: ast.AST,
                       method: str) -> Optional[SourceSpan]:
        inherited = super()._span_for_view(index, target, method)
        if inherited is not None:
            return inherited
        if not isinstance(target, ast.Call):
            return None
        func = target.func
        if not (isinstance(func, ast.Attribute) and func.attr == "as_view"):
            return None
        base = func.value
        candidates = []
        if isinstance(base, ast.Attribute):          # module.View.as_view()
            try:
                candidates.append((ast.unparse(base.value), base.attr))
            except Exception:
                return None
        elif isinstance(base, ast.Name):             # View.as_view()
            candidates.append((base.id, base.id))
        else:
            return None

        imports = self._import_map(index)
        for local, class_name in candidates:
            for module in (imports.get(local, ""), local):
                if not module:
                    continue
                remote = self._resolve_module(module, index.path)
                if remote is None:
                    continue
                span = self._class_handler(remote, class_name, method)
                if span is not None:
                    span.file = remote.path
                    return span
        return None

    def __init__(self, root: str, urlconfs: Optional[List[str]] = None):
        super().__init__(root, urlconfs)
        for route in self.routes:
            route.endpoint = normalize_endpoint(route.endpoint)
            # an empty re_path(r"$") under "api/mechanic/" leaves a trailing
            # slash; lookups strip it, so the index must too
            if len(route.endpoint) > 1:
                route.endpoint = route.endpoint.rstrip("/") or "/"

    def _pattern_for(self, entry):
        
        cached = self._route_patterns.get(entry.endpoint)
        if cached is not None:
            return cached
        cached = django_route_to_regex(_PLACEHOLDER.sub("<x>", entry.endpoint))
        self._route_patterns[entry.endpoint] = cached
        return cached


class DjangoPatcher(Patcher):
    

    @staticmethod
    def _check_cbv_invariants(span: SourceSpan, new_code: str) -> ast.Module:
        
        tree = _parse_snippet(new_code, span.indent)
        functions = [n for n in tree.body
                     if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        if not functions:
            raise PatchRejected("no function definition found in the generated code")
        if len(functions) > 1:
            raise PatchRejected(
                "generated {} top-level functions; exactly one is allowed".format(
                    len(functions)))
        expected = span.name.rpartition(".")[2] or span.name
        if functions[0].name != expected:
            raise PatchRejected(
                "function name changed ({!r} -> {!r}); the framework and other "
                "code may reference it".format(expected, functions[0].name))
        new_sig = SourceIndex._signature_text(functions[0])
        if new_sig != span.signature:
            raise PatchRejected(
                "parameter list changed ({} -> {}); the framework binds by "
                "name, so this breaks routing".format(span.signature, new_sig))
        return tree

    def build_candidate(self, span: SourceSpan, new_code: str,
                        extra_imports: Optional[List[str]] = None) -> str:
        """Identical to the inherited version, with a CBV-aware node lookup."""
        if getattr(span, "kind", "") != "cbv":
            return super().build_candidate(span, new_code, extra_imports)

        self._check_cbv_invariants(span, new_code)
        check_imports_allowed(extra_imports, _imported_roots(self.index.tree))
        original_block = self.index.original_slice(span)
        spliced = self.index.source.replace(
            original_block, new_code.rstrip("\n"), 1)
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
                "the patched file would not parse (line {}: {})".format(
                    exc.lineno, exc.msg)) from exc

        before = _route_count(self.index.tree)
        after = _route_count(tree)
        if after < before:
            raise PatchRejected(
                "route count would drop from {} to {}".format(before, after))

        
        target = (find_cbv_function(tree, span.name)
                  or _function_node(tree, span.name) or tree)
        names = undefined_names(target, module_names_of(tree))
        if names:
            raise PatchRejected(
                "the fix uses names that nothing imports: " + ", ".join(names))
        return spliced

    def restore_function(self, name: str, original_text: str) -> bool:
        """Per-function restore for CBV spans, which ``find_function`` misses."""
        index = SourceIndex(self.target_file)
        span = index.find_function(name)
        if span is None:
            span = self._find_qualified(index, name)
        if span is None:
            return False
        current_block = index.original_slice(span)
        if current_block.strip() == original_text.strip():
            return True
        candidate = index.source.replace(current_block,
                                         original_text.rstrip("\n"), 1)
        try:
            ast.parse(candidate, filename=self.target_file)
        except SyntaxError:
            return False
        with open(self.target_file, "w", encoding="utf-8") as handle:
            handle.write(candidate)
        self.index = SourceIndex(self.target_file)
        return True

    @staticmethod
    def _find_qualified(index: SourceIndex, name: str):
        """Locate a 'Class.method' span by rebuilding it from the AST."""
        if "." not in name:
            return None
        class_name, _, method_name = name.rpartition(".")
        for node in ast.walk(index.tree):
            if isinstance(node, ast.ClassDef) and node.name == class_name:
                for child in node.body:
                    if isinstance(child, (ast.FunctionDef,
                                          ast.AsyncFunctionDef)) \
                            and child.name == method_name:
                        decorators = [d.lineno for d in child.decorator_list]
                        return SourceSpan(
                            name=name, kind="cbv", method=None, path=None,
                            decorator_start=min(decorators, default=child.lineno),
                            start=child.lineno, end=child.end_lineno,
                            is_async=isinstance(child, ast.AsyncFunctionDef),
                            signature=SourceIndex._signature_text(child),
                            indent=" " * (child.col_offset or 0),
                            decorator_lines=[], decorator_dumps=[],
                            file=index.path,
                        )
        return None


class DjangoRemediator(Remediator):
    

    def _build_index(self):
        if self.project is not None:
            return DjangoProjectIndex(self.project.root, self.project.urlconfs)
        return SourceIndex(self.source_file)

    def _patcher_for(self, span: SourceSpan) -> Patcher:
        path = getattr(span, "file", "") or self.source_file
        if path not in self._patchers:
            self._patchers[path] = DjangoPatcher(path,
                                                 backup_root=self.backup_root)
        return self._patchers[path]

    def resolve(self, index, finding: Finding) -> Tuple[Optional[SourceSpan], str]:
        
        span, note = super().resolve(index, finding)
        self._active_cbv = span
        return span, note

    def apply_finding(self, finding: Finding, index):
        
        span = getattr(self, "_active_cbv", None)
        method = span.name.rsplit(".", 1)[-1] if span and "." in span.name else None
        if method is None:
            return super().apply_finding(finding, index)

        
        class _CBVNameProxy:
            def __init__(self, client):
                self._client = client

            def complete_fix(self, *args, **kwargs):
                fix = self._client.complete_fix(*args, **kwargs)
                if fix.target_function == method:
                    fix.target_function = span.name
                return fix

            def __getattr__(self, name):
                return getattr(self._client, name)

        if self.client is None:
            return super().apply_finding(finding, index)

        saved_client, saved_unusable = self.client, getattr(self.client, "unusable", None)
        proxy = _CBVNameProxy(saved_client)
        proxy.unusable = saved_unusable
        self.client = proxy
        try:
            return super().apply_finding(finding, index)
        finally:
            self.client = saved_client