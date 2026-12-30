from __future__ import annotations
from dataclasses import dataclass
from typing import List, Optional


@dataclass
class PlanItem:
    owasp_id: str
    title: str
    severity: str
    endpoint: str
    method: str
    function_name: Optional[str]
    target_file: str
    reason_if_skipped: str = ""


def render_plan(items: List[PlanItem], target: str, model: str) -> str:
    lines = [
        "",
        "=" * 78,
        f"  PROPOSED MITIGATION PLAN  -  target: {target}",
        "=" * 78,
        f"  model            : {model}  (via GroqCloud)",
        f"  source file(s)   : {sorted({i.target_file for i in items})}",
        f"  findings planned : {len(items)}",
        "",
    ]
    width = 0
    for index, item in enumerate(items, 1):
        width = max(width, len(f"  [{index:2}] {item.owasp_id}"))
    for index, item in enumerate(items, 1):
        lines.append(f"  [{index:2}] {item.owasp_id}  {item.title}")
        lines.append(f"        endpoint : {item.method} {item.endpoint}")
        lines.append(f"        function : {item.function_name or '-'}")
        if item.reason_if_skipped:
            lines.append(f"        note     : {item.reason_if_skipped}")
        lines.append("")
    lines += [
        "-" * 78,
        "  For each approved finding the layer will:",
        "    1. send that ONE function to the model (plus scanner evidence),",
        "    2. validate the reply (decorator, name, parameters, syntax, imports),",
        "    3. back up the file, then apply a one-function diff,",
        "    4. restart the application and health-check it,",
        "    5. re-scan with the existing ASTRA framework and compare,",
        "    6. roll the file back if the finding persists or anything regresses.",
        "-" * 78,
    ]
    return "\n".join(lines)


def ask_plan_approval(items: List[PlanItem], target: str, model: str,
                      assume_yes: bool = False, stream: bool = True) -> List[int]:
    
    allowed = [i for i, item in enumerate(items, 1) if item.function_name]
    if not allowed:
        print("\n  No finding could be mapped to a source function. "
              "Nothing can be patched automatically.")
        return []

    print(render_plan(items, target, model))

    if assume_yes:
        print("  --yes supplied: approving all patchable findings.\n")
        return allowed

    print("  Approve which findings? e.g. '1,3,5-7' or 'all' or 'none'")
    if not stream:
        return []
    try:
        answer = input("  > ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return []

    if answer in ("", "none", "n", "no", "q", "quit"):
        print("  Nothing approved - no model calls will be made and no files touched.")
        return []
    if answer in ("all", "a", "y", "yes"):
        return allowed

    selected: List[int] = []
    for chunk in answer.replace(" ", "").split(","):
        if not chunk:
            continue
        if "-" in chunk:
            start, _, end = chunk.partition("-")
            try:
                low, high = int(start), int(end)
            except ValueError:
                continue
            if low > high:
                low, high = high, low
            selected.extend(range(low, high + 1))
        else:
            try:
                selected.append(int(chunk))
            except ValueError:
                continue
    return sorted({n for n in selected if n in allowed})
