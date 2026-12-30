from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

HTTP_VERBS = {"get", "post", "put", "patch", "delete", "head", "options"}


@dataclass
class SourceSpan:
    name: str
    kind: str
    method: Optional[str] = None
    path: Optional[str] = None
    decorator_start: int = 0
    start: int = 0
    end: int = 0
    is_async: bool = False
    signature: str = ""
    indent: str = "    "
    decorator_lines: List[str] = field(default_factory=list)
    decorator_dumps: List[str] = field(default_factory=list)
    file: str = ""

    @property
    def span_len(self) -> int:
        return self.end - self.decorator_start + 1


def _decorator_call(node: ast.AST):
    if not isinstance(node, ast.Call):
        return None, None, None
    func = node.func
    if not isinstance(func, ast.Attribute):
        return None, None, None
    attr = func.attr
    if attr in HTTP_VERBS and node.args and isinstance(node.args[0], ast.Constant) \
            and isinstance(node.args[0].value, str):
        return "route", attr.upper(), node.args[0].value
    if attr == "middleware":
        return "middleware", None, None
    if attr == "exception_handler":
        return "handler", None, None
    if attr == "route":
        return "route", None, None
    return None, None, None


def module_names_of(tree: ast.Module) -> set:
    names: set = set()
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                names.add(alias.asname or alias.name.split(".")[0])
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    names.add(target.id)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names.add(node.target.id)
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                names.add(alias.asname or alias.name.split(".")[0])
    return names


def _canonical_decorator(node: ast.AST) -> str:
    return ast.dump(node, annotate_fields=True)


def _template_to_regex(path: str) -> re.Pattern:
    out = ["^"]
    for segment in re.split(r"(\{[^}]+\})", path):
        if segment.startswith("{") and segment.endswith("}"):
            out.append(r"[^/]+")
        else:
            out.append(re.escape(segment))
    out.append(r"/?$")
    return re.compile("".join(out))


def insert_imports(source: str, statements: List[str],
                   return_added: bool = False):
    statements = [s for s in statements if s.strip()]
    if not statements:
        return (source, []) if return_added else source
    tree = ast.parse(source)
    anchor = 0
    existing = set()
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            anchor = max(anchor, node.end_lineno)
    lines = source.splitlines()
    existing = {line.strip() for line in lines}
    added: List[str] = []
    for statement in statements:
        if statement.strip() in existing:
            continue
        lines.insert(anchor + len(added), statement)
        existing.add(statement.strip())
        added.append(statement)
    text = "\n".join(lines) + ("\n" if source.endswith("\n") else "")
    return (text, added) if return_added else text


class SourceIndex:
    def __init__(self, path: str):
        self.path = path
        with open(path, "r", encoding="utf-8") as handle:
            self.source = handle.read()
        self.lines = self.source.splitlines()
        self.tree = ast.parse(self.source, filename=path)
        self.spans: List[SourceSpan] = []
        self.module_names: set = set()
        self.imports: List[Tuple[int, str]] = []
        self._build()

    def _build(self) -> None:
        for node in self.tree.body:
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                for alias in node.names:
                    bound = alias.asname or alias.name.split(".")[0]
                    self.module_names.add(bound)
                self.imports.append((node.end_lineno, ""))
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.spans.append(self._span_for(node))
            elif isinstance(node, ast.ClassDef):
                self.module_names.add(node.name)
                for sub in node.body:
                    if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        self.module_names.add(sub.name)
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        self.module_names.add(target.id)
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                self.module_names.add(node.target.id)
        for node in ast.walk(self.tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                self.module_names.add(node.name)

    def _span_for(self, node) -> SourceSpan:
        kind, method, route_path = "function", None, None
        decorator_lines: List[str] = []
        for dec in node.decorator_list:
            d_kind, d_method, d_path = _decorator_call(dec)
            if d_kind:
                kind = d_kind
                method, route_path = d_method, d_path
            decorator_lines.append(
                self.lines[dec.lineno - 1] if dec.lineno <= len(self.lines) else ""
            )

        decorator_start = min([d.lineno for d in node.decorator_list], default=node.lineno)
        return SourceSpan(
            name=node.name,
            kind=kind,
            method=method,
            path=route_path,
            decorator_start=decorator_start,
            start=node.lineno,
            end=node.end_lineno,
            is_async=isinstance(node, ast.AsyncFunctionDef),
            signature=self._signature_text(node),
            indent=" " * (node.col_offset if node.col_offset is not None else 0) or "",
            decorator_lines=decorator_lines,
            decorator_dumps=[_canonical_decorator(d) for d in node.decorator_list],
        )

    @staticmethod
    def _signature_text(node) -> str:
        args = node.args
        pieces = [a.arg for a in getattr(args, "posonlyargs", [])]

        positional = list(args.args)
        default_offset = len(positional) - len(args.defaults)
        for index, arg in enumerate(positional):
            default = None
            if index >= default_offset:
                default = args.defaults[index - default_offset]
            suffix = f"={ast.unparse(default)}" if default is not None else ""
            pieces.append(f"{arg.arg}{suffix}")

        if args.vararg:
            pieces.append("*" + args.vararg.arg)
        for arg, default in zip(args.kwonlyargs, args.kw_defaults):
            suffix = f"={ast.unparse(default)}" if default is not None else ""
            pieces.append(f"{arg.arg}{suffix}")
        if args.kwarg:
            pieces.append("**" + args.kwarg.arg)
        return "(" + ", ".join(pieces) + ")"

    def find_by_route(self, method: Optional[str], endpoint: str) -> Optional[SourceSpan]:
        endpoint = (endpoint or "").strip()
        if not endpoint:
            return None
        method = (method or "").upper()

        for span in self.spans:
            if span.kind == "route" and span.path == endpoint and (not method or span.method == method):
                return span

        if endpoint.startswith("/"):
            for span in self.spans:
                if span.kind != "route" or not span.path:
                    continue
                if method and span.method and span.method != method:
                    continue
                if _template_to_regex(span.path).match(endpoint):
                    return span

        tail = endpoint.rstrip("/").rsplit("/", 1)[-1]
        for span in self.spans:
            if span.kind == "route" and span.path and span.path.rstrip("/").endswith("/" + tail):
                return span
        return None

    def find_function(self, name: str) -> Optional[SourceSpan]:
        for span in self.spans:
            if span.name == name:
                return span
        return None

    def find_middleware(self) -> List[SourceSpan]:
        return [s for s in self.spans if s.kind in ("middleware", "handler")]

    def helper_spans(self) -> List[SourceSpan]:
        return [s for s in self.spans if s.kind in ("function", "middleware", "handler")]

    def context_source(self, span: SourceSpan, limit: int = 6) -> str:
        return self.original_slice(span)

    def name_for_endpoint(self, method: Optional[str], endpoint: str) -> Optional[str]:
        span = self.find_by_route(method, endpoint)
        return span.name if span else None

    def original_slice(self, span: SourceSpan) -> str:
        return "\n".join(self.lines[span.decorator_start - 1:span.end])

    def apply_imports(self, statements: List[str]) -> str:
        return insert_imports(self.source, statements)
