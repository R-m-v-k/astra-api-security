from __future__ import annotations

import ast
import os
import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from mitigation.source_index import SourceIndex, SourceSpan, module_names_of

SKIP_DIRS = {"__pycache__", ".git", ".idea", "node_modules", "venv", ".venv",
             "migrations", "site-packages", "static", "templates", "media"}
HTTP_VERBS = ("get", "post", "put", "patch", "delete", "head", "options")
URL_CALLS = {"path", "re_path", "url", "include"}
CBV_HANDLER = {"GET": "get", "POST": "post", "PUT": "put", "PATCH": "patch",
               "DELETE": "delete", "HEAD": "head", "OPTIONS": "options"}


def join_url(*parts: str) -> str:
    segments = [p.strip("/") for p in parts if p and p.strip("/")]
    return "/" + "/".join(segments) if segments else "/"


def django_route_to_regex(route: str) -> re.Pattern:
    out = ["^"]
    for part in re.split(r"(<[^>]+>)", route or ""):
        if part.startswith("<") and part.endswith(">"):
            spec = part[1:-1]
            converter = spec.split(":", 1)[0] if ":" in spec else "str"
            out.append(".+" if converter == "path" else "[^/]+")
        else:
            out.append(re.escape(part))
    out.append("$")
    return re.compile("".join(out))


@dataclass
class RouteEntry:
    endpoint: str
    span: SourceSpan
    file: str


class ProjectIndex:
    def __init__(self, root: str, urlconfs: Optional[List[str]] = None):
        self.root = os.path.abspath(root)
        if not os.path.isdir(self.root):
            raise FileNotFoundError(f"project root not found: {self.root}")
        self.urlconfs = [str(u) for u in (urlconfs or [])]
        self.files: Dict[str, SourceIndex] = {}
        self.routes: List[RouteEntry] = []
        self._import_maps: Dict[str, Dict[str, str]] = {}
        self._django_name_cache: Dict[str, set] = {}
        self._route_patterns: Dict[str, re.Pattern] = {}
        self._load_files()
        self._discover_routes(urlconfs or [])

    def _python_files(self) -> List[str]:
        found: List[str] = []
        for base, dirs, names in os.walk(self.root):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.startswith(".")]
            for name in names:
                if name.endswith(".py"):
                    found.append(os.path.join(base, name))
        return sorted(found)

    def _load_files(self) -> None:
        for path in self._python_files():
            try:
                self.files[path] = SourceIndex(path)
            except (SyntaxError, UnicodeDecodeError, ValueError):
                continue

    def index_for(self, path: str) -> Optional[SourceIndex]:
        return self.files.get(os.path.abspath(path))

    def _relative(self, path: str) -> str:
        return os.path.relpath(path, self.root).replace("\\", "/")

    def _dotted_base(self, path: str) -> str:
        directory = self._relative(os.path.dirname(path))
        return "" if directory == "." else directory.replace("/", ".")

    def _resolve_module(self, dotted: str, importer: str) -> Optional[SourceIndex]:
        dotted = dotted.strip()
        if dotted.startswith("."):
            base = self._dotted_base(importer)
            parts = base.split(".") if base else []
            for _ in range(dotted.count(".") - 1):
                if parts:
                    parts.pop()
            dotted = ".".join([p for p in parts if p] + dotted.lstrip(".").split("."))
        if not dotted:
            return None
        relative = dotted.replace(".", os.sep) + ".py"
        candidate = os.path.join(self.root, relative)
        if os.path.isfile(candidate):
            return self.index_for(candidate)
        package = os.path.join(self.root, dotted.replace(".", os.sep), "__init__.py")
        if os.path.isfile(package):
            return self.index_for(package)
        return None

    def _import_map(self, index: SourceIndex) -> Dict[str, str]:
        cached = self._import_maps.get(index.path)
        if cached is not None:
            return cached
        mapping: Dict[str, str] = {}
        for node in ast.walk(index.tree):
            if isinstance(node, ast.ImportFrom) and node.module and not node.level:
                for alias in node.names:
                    mapping[alias.asname or alias.name] = f"{node.module}.{alias.name}"
            elif isinstance(node, ast.ImportFrom) and node.module and node.level:
                base = self._dotted_base(index.path)
                parts = base.split(".") if base else []
                for _ in range(node.level - 1):
                    if parts:
                        parts.pop()
                prefix = ".".join([p for p in parts if p])
                for alias in node.names:
                    full = f"{prefix}.{alias.name}" if prefix else alias.name
                    mapping[alias.asname or alias.name] = full
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    mapping[alias.asname or alias.name.split(".")[0]] = alias.name
        self._import_maps[index.path] = mapping
        return mapping

    @staticmethod
    def _first_str_arg(node: ast.Call) -> Optional[str]:
        for arg in node.args:
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                return arg.value
        return None

    def _span_for_view(self, index: SourceIndex, target: ast.AST,
                       method: str) -> Optional[SourceSpan]:
        if isinstance(target, ast.Call):
            func = target.func
            if isinstance(func, ast.Attribute) and func.attr == "as_view" \
                    and isinstance(func.value, ast.Name):
                return self._cbv_handler(index, func.value.id, method)
            return None
        if isinstance(target, ast.Constant) and isinstance(target.value, str):
            return self._span_from_dotted(index, target.value, method)
        if isinstance(target, ast.Attribute):
            if isinstance(target.value, ast.Name):
                module = self._import_map(index).get(target.value.id)
                if module:
                    remote = self._resolve_module(module, index.path)
                    if remote is not None:
                        span = remote.find_function(target.attr)
                        if span is not None:
                            span.file = remote.path
                            return span
            return self._span_from_dotted(index, target.attr, method)
        if isinstance(target, ast.Name):
            local = index.find_function(target.id)
            if local is not None:
                local.file = index.path
                return local
            module = self._import_map(index).get(target.id)
            if module:
                return self._span_from_dotted(index, f"{module}.{target.id}", method)
        return None

    def _span_from_dotted(self, index: SourceIndex, dotted: str,
                          method: str) -> Optional[SourceSpan]:
        if "." not in dotted:
            local = index.find_function(dotted)
            if local is not None:
                local.file = index.path
            return local
        module_path, _, attribute = dotted.rpartition(".")
        remote = self._resolve_module(module_path, index.path)
        if remote is None:
            return None
        span = remote.find_function(attribute)
        if span is None:
            span = self._class_handler(remote, attribute, method)
        if span is not None:
            span.file = remote.path
        return span

    def _class_handler(self, index: SourceIndex, class_name: str,
                       method: str) -> Optional[SourceSpan]:
        for node in ast.walk(index.tree):
            if isinstance(node, ast.ClassDef) and node.name == class_name:
                wanted = CBV_HANDLER.get(method.upper())
                for child in node.body:
                    if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) \
                            and child.name == wanted:
                        return SourceSpan(
                            name=f"{class_name}.{child.name}", kind="cbv",
                            method=method.upper(), path=None,
                            decorator_start=min([d.lineno for d in child.decorator_list],
                                                 default=child.lineno),
                            start=child.lineno, end=child.end_lineno,
                            is_async=isinstance(child, ast.AsyncFunctionDef),
                            signature=SourceIndex._signature_text(child),
                            indent=" " * (child.col_offset or 0),
                            decorator_lines=[],
                            decorator_dumps=[],
                        )
        return None

    def _cbv_handler(self, index: SourceIndex, class_name: str,
                     method: str) -> Optional[SourceSpan]:
        return self._class_handler(index, class_name, method)

    def _candidate_urlconfs(self, explicit: List[str]) -> List[str]:
        if explicit:
            resolved = []
            for item in explicit:
                path = item if os.path.isabs(item) else os.path.join(self.root, item)
                index = self.index_for(path)
                if index is not None:
                    resolved.append(path)
            return resolved
        root_conf = self._root_urlconf()
        if root_conf:
            return [root_conf]
        return [p for p in self.files if p.endswith("urls.py")]

    def _root_urlconf(self) -> Optional[str]:
        """The file named by settings.ROOT_URLCONF, if the project has one.
        Walking only the root keeps included urlconfs from also being indexed
        as if they were mounted at '/', which would map '/' to the wrong view."""
        pattern = re.compile(r"""^ROOT_URLCONF\s*=\s*["']([\w.]+)["']""", re.M)
        for path, index in self.files.items():
            if ("settings" not in os.path.basename(os.path.dirname(path))
                    and "settings" not in os.path.basename(path)):
                continue
            match = pattern.search(getattr(index, "source", "") or "")
            if not match:
                continue
            rel = match.group(1).replace(".", os.sep) + ".py"
            for candidate in self.files:
                if candidate.endswith(os.sep + rel):
                    return candidate
        return None

    def _discover_routes(self, explicit: List[str]) -> None:
        for urlconf in self._candidate_urlconfs(explicit):
            index = self.files[urlconf]
            self._walk_patterns(index, "", seen=set())

    def _django_names(self, index: SourceIndex) -> set:
        cached = self._django_name_cache.get(index.path)
        if cached is not None:
            return cached
        names: set = set()
        for local, dotted in self._import_map(index).items():
            if dotted.startswith("django"):
                names.add(local)
        self._django_name_cache[index.path] = names
        return names

    def _is_url_call(self, node: ast.Call, django_names: set) -> Optional[str]:
        func = node.func
        if isinstance(func, ast.Name):
            return func.id if func.id in django_names and func.id in URL_CALLS else None
        if isinstance(func, ast.Attribute):
            if func.attr not in URL_CALLS:
                return None
            try:
                base = ast.unparse(func.value)
            except Exception:
                base = ""
            if base in django_names or base == "django" or base.startswith("django."):
                return func.attr
        return None

    def _walk_patterns(self, index: SourceIndex, prefix: str, depth: int = 0,
                       seen: Optional[set] = None) -> None:
        if depth > 6:
            return
        seen = seen if seen is not None else set()
        if index.path in seen:
            return
        seen.add(index.path)
        django_names = self._django_names(index)

        for node in ast.walk(index.tree):
            if not isinstance(node, ast.Call):
                continue
            attr = self._is_url_call(node, django_names)
            if attr is None:
                continue

            if attr == "include":
                nested = self._resolve_include(node, index)
                if nested is None:
                    continue
                sub_index, sub_prefix = nested
                self._walk_patterns(sub_index, join_url(prefix, sub_prefix),
                                    depth + 1, seen)
                continue

            if not node.args:
                continue
            route_node = node.args[0]
            if not (isinstance(route_node, ast.Constant)
                    and isinstance(route_node.value, str)):
                continue
            route = route_node.value

            inline_include = None
            for arg in node.args[1:]:
                if isinstance(arg, ast.Call) and self._is_url_call(arg, django_names) == "include":
                    inline_include = arg
                    break
            if inline_include is not None:
                nested = self._resolve_include(inline_include, index)
                if nested is None:
                    continue
                sub_index, sub_prefix = nested
                self._walk_patterns(sub_index, join_url(prefix, route, sub_prefix),
                                    depth + 1, seen)
                continue

            endpoint = join_url(prefix, route)
            if len(node.args) < 2:
                continue
            for method in HTTP_VERBS:
                span = self._span_for_view(index, node.args[1], method.upper())
                if span is not None:
                    self.routes.append(RouteEntry(endpoint, span, span.file or index.path))
                    if span.kind != "cbv":
                        break

    def _resolve_include(self, call: ast.Call,
                         index: SourceIndex) -> Optional[Tuple[SourceIndex, str]]:
        module = None
        sub_prefix = ""
        for arg in call.args:
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                module = arg.value
                break
        for keyword in call.keywords:
            if keyword.arg == "module" and isinstance(keyword.value, ast.Constant):
                module = keyword.value.value
            if keyword.arg == "namespace" and isinstance(keyword.value, ast.Constant) \
                    and isinstance(keyword.value.value, str):
                sub_prefix = keyword.value.value
        if module is None:
            return None
        resolved = self._resolve_module(module, index.path)
        if resolved is None:
            return None
        return resolved, sub_prefix

    def find_by_route(self, method: Optional[str], endpoint: str) -> Optional[SourceSpan]:
        endpoint = (endpoint or "").strip()
        if not endpoint.startswith("/"):
            return None
        method = (method or "").upper()
        # Django routes are indexed without the trailing slash; scanner
        # findings keep it ("/api/profile/"). Compare both the same way.
        if len(endpoint) > 1:
            endpoint = endpoint.rstrip("/")

        for entry in self.routes:
            if entry.endpoint == endpoint and (not method or entry.span.method == method
                                               or entry.span.method is None):
                return entry.span
        candidates = [e for e in self.routes if self._pattern_for(e).match(endpoint)]
        if method:
            preferred = [e for e in candidates if e.span.method == method]
            if preferred:
                candidates = preferred
        if candidates:
            candidates.sort(key=lambda e: len(e.endpoint), reverse=True)
            return candidates[0].span
        return None

    def _pattern_for(self, entry: RouteEntry) -> re.Pattern:
        cached = self._route_patterns.get(entry.endpoint)
        if cached is None:
            cached = django_route_to_regex(entry.endpoint)
            self._route_patterns[entry.endpoint] = cached
        return cached

    def find_function(self, name: str) -> Optional[SourceSpan]:
        for index in self.files.values():
            span = index.find_function(name)
            if span is not None:
                span.file = index.path
                return span
        return None

    def helper_spans(self, span: SourceSpan) -> List[SourceSpan]:
        index = self.index_for(span.file) if getattr(span, "file", None) else None
        if index is None:
            return []
        return [h for h in index.helper_spans() if h.name != span.name]

    def original_slice(self, span: SourceSpan) -> str:
        index = self.index_for(span.file) if getattr(span, "file", None) else None
        if index is None:
            return ""
        return index.original_slice(span)

    def describe(self) -> str:
        files = len(self.files)
        routes = len({e.endpoint for e in self.routes})
        return f"{files} python file(s), {routes} url pattern(s)"
