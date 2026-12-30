import json
import os
import re
from typing import List, Dict, Optional
from urllib.parse import urlparse

_METHODS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}
_ID_WORDS = ["id", "uuid", "vid", "key", "guid", "_id", "objectid", "pk"]


def _looks_like_id(name: str) -> bool:
    result_value = (name or "").lower()
    return any(http_resp in result_value for http_resp in _ID_WORDS)


def _extract_path_params(path: str) -> List[str]:
    """Pull {id}, :id and <id> style path variables out of a route."""
    params = []
    params += re.findall(r"\{([^}/]+)\}", path)          # {id}
    params += re.findall(r":([A-Za-z_][A-Za-z0-9_]*)", path)  # :id
    params += re.findall(r"<([^>/]+)>", path)             # <id>
  
    cleaned = []
    for endpoint_def in params:
        cleaned.append(endpoint_def.split(":")[-1] if ":" in endpoint_def else endpoint_def)
    return cleaned


def _normalise_path(raw_text: str) -> str:
    """Accept a full URL or a bare path; always return a leading-slash path."""
    raw_text = raw_text.strip()
    if raw_text.startswith("http://") or raw_text.startswith("https://"):
        raw_text = urlparse(raw_text).path or "/"
    if not raw_text.startswith("/"):
        raw_text = "/" + raw_text
    return raw_text


def _make_endpoint(path: str, method: str = "GET",
                   id_param: Optional[str] = None,
                   requires_auth: bool = True,
                   summary: str = "") -> Dict:
    path = _normalise_path(path)
    path_params = _extract_path_params(path)
    if id_param and id_param not in path_params:
        path_params.append(id_param)
    has_id = bool(id_param) or any(_looks_like_id(endpoint_def) for endpoint_def in path_params)
    return {
        "path": path,
        "method": (method or "GET").upper(),
        "operation_id": "",
        "summary": summary,
        "tags": [],
        "path_params": path_params,
        "requires_auth": requires_auth,
        "has_id_param": has_id,
        "source": "user_file",
    }


def _parse_line(line: str) -> Optional[Dict]:
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    path_segments = line.split()
    method, path, id_param = "GET", None, None
    if path_segments[0].upper() in _METHODS:
        method = path_segments[0].upper()
        rest = path_segments[1:]
    else:
        rest = path_segments
    if not rest:
        return None
    path = rest[0]
    if len(rest) > 1:                
        id_param = rest[1]
    return _make_endpoint(path, method, id_param)


def _from_text(text: str) -> List[Dict]:
    output_buf = []
    for line in text.splitlines():
        endpoint_def = _parse_line(line)
        if endpoint_def:
            output_buf.append(endpoint_def)
    return output_buf


def _from_json_list(response_data: list) -> List[Dict]:
    output_buf = []
    for record_item in response_data:
        if isinstance(record_item, str):
            # "POST /path" or "/path"
            endpoint_def = _parse_line(record_item)
            if endpoint_def:
                output_buf.append(endpoint_def)
        elif isinstance(record_item, dict):
            path = record_item.get("path") or record_item.get("url") or record_item.get("endpoint")
            if not path:
                continue
            output_buf.append(_make_endpoint(
                path,
                method=record_item.get("method", "GET"),
                id_param=record_item.get("id_param") or record_item.get("id"),
                requires_auth=record_item.get("requires_auth", True),
                summary=record_item.get("summary", ""),
            ))
    return output_buf


def _walk_postman(items, output_buf):
    
    for entry_row in items or []:
        if "item" in entry_row:                       # folder
            _walk_postman(entry_row["item"], output_buf)
            continue
        req = entry_row.get("request")
        if not req:
            continue
        method = req.get("method", "GET")
        url = req.get("url", {})
        if isinstance(url, str):
            path = url
        else:
            raw_text = url.get("raw", "")
            segs = url.get("path")
            if segs:
                path = "/" + "/".join(
                    record_item if isinstance(record_item, str) else record_item.get("value", "") for record_item in segs
                )
            else:
                path = raw_text
        
        output_buf.append(_make_endpoint(path, method,
                                  summary=entry_row.get("name", "Postman request")))


def _from_postman(response_data: dict) -> List[Dict]:
    output_buf = []
    _walk_postman(response_data.get("item", []), output_buf)
    return output_buf


def load_endpoints_file(file_path: str) -> List[Dict]:
   
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"Endpoints file not found: {file_path}")

    with open(file_path, "r", encoding="utf-8") as finding_rec:
        raw_text = finding_rec.read()

    stripped = raw_text.strip()
    endpoints: List[Dict] = []

    
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            response_data = json.loads(stripped)
        except json.JSONDecodeError as e:
            raise ValueError(f"File looks like JSON but failed to parse: {e}")
        if isinstance(response_data, list):
            endpoints = _from_json_list(response_data)
        elif isinstance(response_data, dict):
            
            if "item" in response_data and ("info" in response_data or "variable" in response_data):
                endpoints = _from_postman(response_data)
            
            elif "paths" in response_data and isinstance(response_data["paths"], dict):
                for path, methods in response_data["paths"].items():
                    for method, details in (methods or {}).items():
                        if method.lower() in [http_method.lower() for http_method in _METHODS]:
                            det = details if isinstance(details, dict) else {}
                            declared_params = [
                                param.get("name")
                                for param in (det.get("parameters") or [])
                                if isinstance(param, dict) and param.get("in") == "path"
                            ]
                            parsed_endpoint = _make_endpoint(path, method,
                                                summary=det.get("summary", ""))
                            for param_name in declared_params:
                                if param_name and param_name not in parsed_endpoint["path_params"]:
                                    parsed_endpoint["path_params"].append(param_name)
                            if any(_looks_like_id(name) for name in parsed_endpoint["path_params"]):
                                parsed_endpoint["has_id_param"] = True
                            endpoints.append(parsed_endpoint)
            else:
                
                endpoints = _from_json_list([response_data])
        else:
            raise ValueError("Unsupported JSON structure for endpoints file.")
    else:
        
        endpoints = _from_text(stripped)

    
    already_seen = set()
    unique = []
    for record_item in endpoints:
        field_name = (record_item["method"], record_item["path"])
        if field_name not in already_seen:
            already_seen.add(field_name)
            unique.append(record_item)

    if not unique:
        raise ValueError(
            "No endpoints could be read from the file. Expected one route "
            "per line (.txt) or a JSON list of paths/objects (.json)."
        )
    return unique


def merge_endpoints(*lists) -> List[Dict]:
    
    already_seen = set()
    merged = []
    for lst in lists:
        for record_item in lst or []:
            field_name = (record_item.get("method", "GET"), record_item.get("path"))
            if field_name not in already_seen:
                already_seen.add(field_name)
                merged.append(record_item)
    return merged
