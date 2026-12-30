import json
import os
import datetime
from typing import List, Dict
from jinja2 import Environment, FileSystemLoader


class ReportGenerator:

    OWASP_MAP = [
        {"id": "API1:2023", "name": "BOLA"},
        {"id": "API2:2023", "name": "Broken Auth"},
        {"id": "API3:2023", "name": "BOPLA"},
        {"id": "API4:2023", "name": "Rate Limiting"},
        {"id": "API5:2023", "name": "BFLA"},
        {"id": "API6:2023", "name": "Business Logic"},
        {"id": "API7:2023", "name": "SSRF"},
        {"id": "API8:2023", "name": "Misconfiguration"},
        {"id": "API9:2023", "name": "Inventory"},
        {"id": "API10:2023", "name": "Unsafe Consumption"},
    ]

    def __init__(self, output_dir: str = "./reports"):
        self.output_dir = output_dir
        os.makedirs(output_dir, exist_ok=True)

    def generate(self, all_findings: List[Dict], target_url: str,
                 scan_start: datetime.datetime, scan_end: datetime.datetime):

        duration = str(scan_end - scan_start).split(".")[0]
        scan_date = scan_end.strftime("%Y-%m-%d %H:%M:%S")
        timestamp = scan_end.strftime("%Y%m%d_%H%M%S")

        # Flatten all findings
        findings = []
        for module_result in all_findings:
            for finding_rec in module_result.get("findings", []):
                findings.append(finding_rec)

        
        summary = {
            "critical": sum(1 for finding_rec in findings if finding_rec["severity"] == "Critical"),
            "high": sum(1 for finding_rec in findings if finding_rec["severity"] == "High"),
            "medium": sum(1 for finding_rec in findings if finding_rec["severity"] == "Medium"),
            "low": sum(1 for finding_rec in findings if finding_rec["severity"] == "Low"),
            "total": len(findings),
        }

        detected_ids = set(finding_rec["owasp_id"] for finding_rec in findings)
        coverage = [
            {**record_item, "detected": record_item["id"] in detected_ids}
            for record_item in self.OWASP_MAP
        ]

       
        json_report = {
            "framework": "ASTRA",
            "target": target_url,
            "scan_date": scan_date,
            "duration": duration,
            "summary": summary,
            "coverage": {
                "detected": len(detected_ids),
                "total": 10,
                "percentage": round(len(detected_ids) / 10 * 100, 1),
            },
            "findings": findings,
        }

        json_out = os.path.join(self.output_dir, f"astra_report_{timestamp}.json")
        with open(json_out, "w") as finding_rec:
            json.dump(json_report, finding_rec, indent=2, default=str)

       
        template_dir = os.path.join(os.path.dirname(__file__), "templates")
        env = Environment(loader=FileSystemLoader(template_dir))

        try:
            env.filters['tojson'] = lambda field_value, **result_value: json.dumps(field_value, indent=result_value.get('indent', None), default=str)
            path_tpl = env.get_template("report.html")
            html_content = path_tpl.render(
                target_url=target_url,
                scan_date=scan_date,
                duration=duration,
                summary=summary,
                coverage=coverage,
                findings=findings,
            )
            html_out = os.path.join(self.output_dir, f"astra_report_{timestamp}.html")
            with open(html_out, "w", encoding="utf-8") as finding_rec:
                finding_rec.write(html_content)
        except Exception as e:
            html_out = None
            print(f"  [!] HTML report error: {e}")

        return json_out, html_out, summary, coverage
