

#Generates JSON-formatted evaluation reports for programmatic analysis.

import json
import os
import sys
from datetime import datetime
from typing import Dict, List, Tuple


if sys.platform == 'win32':
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding='utf-8')
        except (AttributeError, ValueError):
            pass


class MitigationEvaluatorJSON:
    """Quantitative evaluator for mitigation reports (JSON output)."""

    def __init__(self, report_path: str):
        self.report_path = report_path
        self.report = self._load_report()
        self.target = self.report.get("target", "unknown")
        self.source_file = self.report.get("source_file", "unknown")

    def _load_report(self) -> Dict:
        """Load mitigation report JSON."""
        if not os.path.exists(self.report_path):
            raise FileNotFoundError(f"Report not found: {self.report_path}")
        with open(self.report_path, 'r', encoding='utf-8') as f:
            return json.load(f)

    def calculate_category_metrics(self) -> Dict:
        """Calculate metrics for each OWASP category."""
        categories = self.report.get("categories", [])
        metrics = {}

        for cat in categories:
            owasp_id = cat.get("owasp_id")
            before = cat.get("before", 0)
            after = cat.get("after", 0)
            cleared = cat.get("cleared", 0)
            regressions = cat.get("regressions", 0)
            reverted = cat.get("reverted", False)
            pass_no = cat.get("pass_no", 1)

            total_attempted = before
            success_rate = (cleared / total_attempted * 100) if total_attempted > 0 else 0
            regression_rate = (regressions / total_attempted * 100) if total_attempted > 0 else 0

            metrics[owasp_id] = {
                "before": before,
                "after": after,
                "cleared": cleared,
                "regressions": regressions,
                "reverted": reverted,
                "pass_no": pass_no,
                "success_rate": round(success_rate, 2),
                "regression_rate": round(regression_rate, 2),
                "reduction": before - after,
                "reduction_pct": round((before - after) / before * 100, 2) if before > 0 else 0,
                "status": self._category_status(before, after, cleared, reverted)
            }

        return metrics

    def _category_status(self, before: int, after: int, cleared: int, reverted: bool) -> str:
        """Determine category status."""
        if reverted:
            return "REVERTED"
        elif after == 0:
            return "FULLY_CLEARED"
        elif cleared > 0:
            return "PARTIALLY_CLEARED"
        elif before == 0:
            return "NO_VULNERABILITIES"
        else:
            return "NOT_CLEARED"

    def calculate_aggregate_metrics(self) -> Dict:
        """Calculate aggregate metrics across all categories."""
        categories = self.report.get("categories", [])
        baseline = self.report.get("baseline_findings", 0)
        scans_performed = self.report.get("scans_performed", 0)
        model_dead = self.report.get("model_dead", False)
        api_usage = self.report.get("api_usage", "")

        model_calls, prompt_tokens, completion_tokens, rate_limits = self._parse_api_usage(api_usage)

        total_before = sum(c.get("before", 0) for c in categories)
        total_after = sum(c.get("after", 0) for c in categories)
        total_cleared = sum(c.get("cleared", 0) for c in categories)
        total_regressions = sum(c.get("regressions", 0) for c in categories)
        total_reverted = sum(1 for c in categories if c.get("reverted", False))

        categories_attempted = sum(1 for c in categories if c.get("before", 0) > 0)
        categories_fully_cleared = sum(1 for c in categories if c.get("after", 0) == 0 and c.get("before", 0) > 0)
        categories_partially_cleared = sum(1 for c in categories if c.get("cleared", 0) > 0 and c.get("after", 0) > 0)

        overall_success_rate = (total_cleared / total_before * 100) if total_before > 0 else 0
        overall_reduction_rate = ((total_before - total_after) / total_before * 100) if total_before > 0 else 0
        model_efficiency = (total_cleared / model_calls * 100) if model_calls > 0 else 0
        reversion_rate = (total_reverted / categories_attempted * 100) if categories_attempted > 0 else 0
        scans_per_fix = scans_performed / total_cleared if total_cleared > 0 else 0

        return {
            "baseline_findings": baseline,
            "final_findings": total_after,
            "total_cleared": total_cleared,
            "total_regressions": total_regressions,
            "total_reverted": total_reverted,
            "overall_success_rate": round(overall_success_rate, 2),
            "overall_reduction_rate": round(overall_reduction_rate, 2),
            "model_efficiency": round(model_efficiency, 2),
            "reversion_rate": round(reversion_rate, 2),
            "scans_performed": scans_performed,
            "scans_per_fix": round(scans_per_fix, 2),
            "categories_attempted": categories_attempted,
            "categories_fully_cleared": categories_fully_cleared,
            "categories_partially_cleared": categories_partially_cleared,
            "category_coverage": round(categories_fully_cleared / 10 * 100, 2),
            "model_dead": model_dead,
            "api_usage": {
                "model_calls": model_calls,
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "total_tokens": prompt_tokens + completion_tokens,
                "rate_limit_waits": rate_limits
            }
        }

    def _parse_api_usage(self, api_usage: str) -> Tuple[int, int, int, int]:
        """Parse API usage string."""
        try:
            parts = api_usage.split(", ")
            model_calls = int(parts[0].split()[0]) if len(parts) > 0 else 0
            prompt_tokens = int(parts[1].split()[0]) if len(parts) > 1 else 0
            completion_tokens = int(parts[2].split()[0]) if len(parts) > 2 else 0
            rate_limits = int(parts[3].split()[0]) if len(parts) > 3 else 0
            return model_calls, prompt_tokens, completion_tokens, rate_limits
        except:
            return 0, 0, 0, 0

    def calculate_per_finding_metrics(self) -> Dict:
        """Calculate metrics for individual findings."""
        results = self.report.get("results", [])
        metrics = {
            "total_findings": len(results),
            "resolved": 0,
            "rejected": 0,
            "reverted": 0,
            "by_status": {},
            "by_category": {},
            "by_confidence": {}
        }

        for result in results:
            status = result.get("status", "unknown")
            owasp_id = result.get("owasp_id", "unknown")
            confidence = result.get("confidence", "unknown")

            if status == "resolved":
                metrics["resolved"] += 1
            elif status == "rejected":
                metrics["rejected"] += 1
            elif status == "reverted":
                metrics["reverted"] += 1

            if owasp_id not in metrics["by_category"]:
                metrics["by_category"][owasp_id] = {"resolved": 0, "rejected": 0, "reverted": 0}
            metrics["by_category"][owasp_id][status] = metrics["by_category"][owasp_id].get(status, 0) + 1

            if confidence not in metrics["by_confidence"]:
                metrics["by_confidence"][confidence] = 0
            metrics["by_confidence"][confidence] += 1

        metrics["by_status"] = {
            "resolved": metrics["resolved"],
            "rejected": metrics["rejected"],
            "reverted": metrics["reverted"]
        }

        return metrics

    def generate_evaluation(self) -> Dict:
        """Generate complete evaluation as JSON."""
        category_metrics = self.calculate_category_metrics()
        aggregate_metrics = self.calculate_aggregate_metrics()
        finding_metrics = self.calculate_per_finding_metrics()

       
        success_threshold = 60.0
        coverage_threshold = 50.0
        efficiency_threshold = 25.0
        reversion_threshold = 10.0

        success_pass = aggregate_metrics['overall_success_rate'] >= success_threshold
        coverage_pass = aggregate_metrics['category_coverage'] >= coverage_threshold
        efficiency_pass = aggregate_metrics['model_efficiency'] >= efficiency_threshold
        reversion_pass = aggregate_metrics['reversion_rate'] <= reversion_threshold

        overall_pass = success_pass and coverage_pass and efficiency_pass and reversion_pass

        evaluation = {
            "metadata": {
                "target": self.target,
                "source_file": self.source_file,
                "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "report_path": self.report_path
            },
            "aggregate_metrics": aggregate_metrics,
            "category_metrics": category_metrics,
            "finding_metrics": finding_metrics,
            "threshold_evaluation": {
                "success_rate": {
                    "threshold": success_threshold,
                    "actual": aggregate_metrics['overall_success_rate'],
                    "pass": success_pass
                },
                "category_coverage": {
                    "threshold": coverage_threshold,
                    "actual": aggregate_metrics['category_coverage'],
                    "pass": coverage_pass
                },
                "model_efficiency": {
                    "threshold": efficiency_threshold,
                    "actual": aggregate_metrics['model_efficiency'],
                    "pass": efficiency_pass
                },
                "reversion_rate": {
                    "threshold": reversion_threshold,
                    "actual": aggregate_metrics['reversion_rate'],
                    "pass": reversion_pass
                }
            },
            "overall_result": {
                "pass": overall_pass,
                "status": "SATISFACTORY" if overall_pass else "NEEDS_IMPROVEMENT"
            },
            "insights": self._generate_insights(aggregate_metrics)
        }

        return evaluation

    def _generate_insights(self, metrics: Dict) -> List[str]:
        """Generate key insights from metrics."""
        insights = []

        if metrics['overall_success_rate'] >= 70:
            insights.append("High success rate indicates effective vulnerability remediation")
        elif metrics['overall_success_rate'] >= 50:
            insights.append("Moderate success rate - some categories may need manual intervention")
        else:
            insights.append("Low success rate - significant manual intervention required")

        if metrics['total_reverted'] > 0:
            insights.append(f"{metrics['total_reverted']} category(s) reverted due to regressions")
            insights.append("Safety mechanisms are working correctly")

        if metrics['model_efficiency'] < 30:
            insights.append("Low model efficiency suggests prompt refinement needed")

        if metrics['api_usage']['rate_limit_waits'] > 0:
            insights.append("Rate limiting encountered - consider increasing --pace parameter")

        return insights

    def save_evaluation(self, output_path: str = None):
        """Save evaluation JSON to file."""
        if output_path is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_dir = os.path.dirname(self.report_path)
            output_path = os.path.join(output_dir, f"mitigation_evaluation_{timestamp}.json")

        evaluation = self.generate_evaluation()
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(evaluation, f, indent=2, default=str)

        print(f"\n[+] Evaluation JSON saved to: {output_path}")
        return output_path


def main():
    
    if len(sys.argv) < 2:
        print("Usage: python mitigation_evaluator_json.py <mitigation_report.json> [output.json]")
        print("\nExample:")
        print("  python mitigation_evaluator_json.py reports/mitigation_custom_api_20261005_174616.json")
        sys.exit(1)

    report_path = sys.argv[1]
    output_path = sys.argv[2] if len(sys.argv) > 2 else None

    try:
        evaluator = MitigationEvaluatorJSON(report_path)
        print(f"\n[*] Loading mitigation report: {report_path}")
        print(f"[*] Target: {evaluator.target}")
        print(f"[*] Source: {evaluator.source_file}")

        print("\n[*] Calculating metrics...")
        output_path = evaluator.save_evaluation(output_path)

        print("\n[*] Summary:")
        evaluation = evaluator.generate_evaluation()
        print(f"    Overall Success Rate: {evaluation['aggregate_metrics']['overall_success_rate']}%")
        print(f"    Category Coverage: {evaluation['aggregate_metrics']['category_coverage']}%")
        print(f"    Model Efficiency: {evaluation['aggregate_metrics']['model_efficiency']}%")
        print(f"    Reversion Rate: {evaluation['aggregate_metrics']['reversion_rate']}%")
        print(f"    Overall Result: {evaluation['overall_result']['status']}")

        print("\n[+] Evaluation complete!")

    except FileNotFoundError as e:
        print(f"\n[!] Error: {e}")
        sys.exit(1)
    except Exception as e:
        print(f"\n[!] Unexpected error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
