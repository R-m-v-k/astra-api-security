#Analyzes mitigation reports to calculate effectiveness metrics:


import json
import os
import sys
from datetime import datetime
from typing import Dict, List, Tuple
from pathlib import Path

# Configure UTF-8 encoding for Windows console
if sys.platform == 'win32':
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding='utf-8')
        except (AttributeError, ValueError):
            pass


class MitigationEvaluator:
   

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

    def generate_report(self) -> str:
        """Build the evaluation report """
        category_metrics = self.calculate_category_metrics()
        aggregate_metrics = self.calculate_aggregate_metrics()
        finding_metrics = self.calculate_per_finding_metrics()

        report = f"""
{'='*80}
ASTRA MITIGATION LAYER - QUANTITATIVE EVALUATION REPORT
{'='*80}

Target: {self.target}
Source: {self.source_file}
Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

{'='*80}
1. AGGREGATE METRICS
{'='*80}

Baseline Findings:          {aggregate_metrics['baseline_findings']}
Final Findings:              {aggregate_metrics['final_findings']}
Total Cleared:               {aggregate_metrics['total_cleared']}
Total Regressions:           {aggregate_metrics['total_regressions']}
Total Reverted:              {aggregate_metrics['total_reverted']}

Overall Success Rate:        {aggregate_metrics['overall_success_rate']}%
Overall Reduction Rate:      {aggregate_metrics['overall_reduction_rate']}%
Model Efficiency:            {aggregate_metrics['model_efficiency']}%
Reversion Rate:              {aggregate_metrics['reversion_rate']}%

Scan Statistics:
  Scans Performed:           {aggregate_metrics['scans_performed']}
  Scans per Fix:             {aggregate_metrics['scans_per_fix']}

Category Coverage:
  Categories Attempted:      {aggregate_metrics['categories_attempted']}/10
  Fully Cleared:             {aggregate_metrics['categories_fully_cleared']}/10
  Partially Cleared:         {aggregate_metrics['categories_partially_cleared']}/10
  Coverage Percentage:       {aggregate_metrics['category_coverage']}%

API Usage:
  Model Calls:               {aggregate_metrics['api_usage']['model_calls']}
  Prompt Tokens:             {aggregate_metrics['api_usage']['prompt_tokens']:,}
  Completion Tokens:         {aggregate_metrics['api_usage']['completion_tokens']:,}
  Total Tokens:              {aggregate_metrics['api_usage']['prompt_tokens'] + aggregate_metrics['api_usage']['completion_tokens']:,}
  Rate Limit Waits:          {aggregate_metrics['api_usage']['rate_limit_waits']}

Model Status:                {'DEAD' if aggregate_metrics['model_dead'] else 'ALIVE'}

{'='*80}
2. PER-CATEGORY ANALYSIS
{'='*80}

{'Category':<20} {'Before':<8} {'After':<8} {'Cleared':<8} {'Success%':<10} {'Status':<20}
{'-'*20} {'-'*8} {'-'*8} {'-'*8} {'-'*10} {'-'*20}
"""

        
        sorted_categories = sorted(category_metrics.items())
        for owasp_id, metrics in sorted_categories:
            report += f"{owasp_id:<20} {metrics['before']:<8} {metrics['after']:<8} {metrics['cleared']:<8} {metrics['success_rate']:<10} {metrics['status']:<20}\n"

        report += f"\n{'='*80}\nDetailed Category Breakdown:\n{'='*80}\n\n"

        for owasp_id, metrics in sorted_categories:
            report += f"""
{owasp_id}
  Vulnerabilities Before:    {metrics['before']}
  Vulnerabilities After:     {metrics['after']}
  Cleared:                  {metrics['cleared']}
  Regressions:              {metrics['regressions']}
  Reverted:                 {metrics['reverted']}
  Pass Number:               {metrics['pass_no']}
  Success Rate:              {metrics['success_rate']}%
  Regression Rate:           {metrics['regression_rate']}%
  Reduction:                {metrics['reduction']} findings ({metrics['reduction_pct']}%)
  Status:                   {metrics['status']}
"""

        report += f"\n{'='*80}\n3. PER-FINDING ANALYSIS\n{'='*80}\n\n"

        report += f"Total Findings Processed:    {finding_metrics['total_findings']}\n\n"
        report += f"By Status:\n"
        report += f"  Resolved:                 {finding_metrics['by_status']['resolved']}\n"
        report += f"  Rejected:                 {finding_metrics['by_status']['rejected']}\n"
        report += f"  Reverted:                 {finding_metrics['by_status']['reverted']}\n\n"

        report += f"By Category:\n"
        for owasp_id, counts in sorted(finding_metrics['by_category'].items()):
            report += f"  {owasp_id}:\n"
            report += f"    Resolved:             {counts['resolved']}\n"
            report += f"    Rejected:             {counts['rejected']}\n"
            report += f"    Reverted:             {counts['reverted']}\n"

        report += f"\nBy Confidence Level:\n"
        for confidence, count in sorted(finding_metrics['by_confidence'].items()):
            report += f"  {confidence:<15} {count}\n"

        report += f"\n{'='*80}\n4. EVALUATION SUMMARY\n{'='*80}\n\n"

        
        success_threshold = 60.0
        coverage_threshold = 50.0
        efficiency_threshold = 25.0
        reversion_threshold = 10.0

        success_pass = aggregate_metrics['overall_success_rate'] >= success_threshold
        coverage_pass = aggregate_metrics['category_coverage'] >= coverage_threshold
        efficiency_pass = aggregate_metrics['model_efficiency'] >= efficiency_threshold
        reversion_pass = aggregate_metrics['reversion_rate'] <= reversion_threshold

        report += f"Threshold Evaluation:\n"
        report += f"  Success Rate (>={success_threshold}%):        {'[PASS]' if success_pass else '[FAIL]'} ({aggregate_metrics['overall_success_rate']}%)\n"
        report += f"  Category Coverage (>={coverage_threshold}%):    {'[PASS]' if coverage_pass else '[FAIL]'} ({aggregate_metrics['category_coverage']}%)\n"
        report += f"  Model Efficiency (>={efficiency_threshold}%):    {'[PASS]' if efficiency_pass else '[FAIL]'} ({aggregate_metrics['model_efficiency']}%)\n"
        report += f"  Reversion Rate (<={reversion_threshold}%):      {'[PASS]' if reversion_pass else '[FAIL]'} ({aggregate_metrics['reversion_rate']}%)\n\n"

        overall_pass = success_pass and coverage_pass and efficiency_pass and reversion_pass
        report += f"Overall Result:                {'[SATISFACTORY]' if overall_pass else '[NEEDS IMPROVEMENT]'}\n\n"

        report += f"Key Insights:\n"
        if aggregate_metrics['overall_success_rate'] >= 70:
            report += f"  • High success rate indicates effective vulnerability remediation\n"
        elif aggregate_metrics['overall_success_rate'] >= 50:
            report += f"  • Moderate success rate - some categories may need manual intervention\n"
        else:
            report += f"  • Low success rate - significant manual intervention required\n"

        if aggregate_metrics['reversion_rate'] > 0:
            report += f"  • {aggregate_metrics['total_reverted']} category(s) reverted due to regressions\n"
            report += f"  • Safety mechanisms are working correctly\n"

        if aggregate_metrics['model_efficiency'] < 30:
            report += f"  • Low model efficiency suggests prompt refinement needed\n"

        if aggregate_metrics['api_usage']['rate_limit_waits'] > 0:
            report += f"  • Rate limiting encountered - consider increasing --pace parameter\n"

        report += f"\n{'='*80}\nEND OF REPORT\n{'='*80}\n"

        return report

    def save_report(self, output_path: str = None):
        """Save evaluation report to file."""
        if output_path is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_dir = os.path.dirname(self.report_path)
            output_path = os.path.join(output_dir, f"mitigation_evaluation_{timestamp}.txt")

        report = self.generate_report()
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(report)

        print(f"\n[+] Evaluation report saved to: {output_path}")
        return output_path


def main():
    """Main entry point."""
    if len(sys.argv) < 2:
        print("Usage: python mitigation_evaluator.py <mitigation_report.json> [output.txt]")
        print("\nExample:")
        print("  python mitigation_evaluator.py reports/mitigation_custom_api_20261005_174616.json")
        sys.exit(1)

    report_path = sys.argv[1]
    output_path = sys.argv[2] if len(sys.argv) > 2 else None

    try:
        evaluator = MitigationEvaluator(report_path)
        print(f"\n[*] Loading mitigation report: {report_path}")
        print(f"[*] Target: {evaluator.target}")
        print(f"[*] Source: {evaluator.source_file}")

        print("\n[*] Calculating category metrics...")
        category_metrics = evaluator.calculate_category_metrics()

        print("[*] Calculating aggregate metrics...")
        aggregate_metrics = evaluator.calculate_aggregate_metrics()

        print("[*] Calculating per-finding metrics...")
        finding_metrics = evaluator.calculate_per_finding_metrics()

        print("[*] Generating evaluation report...")
        output_path = evaluator.save_report(output_path)

        print("\n[*] Summary:")
        print(f"    Overall Success Rate: {aggregate_metrics['overall_success_rate']}%")
        print(f"    Category Coverage: {aggregate_metrics['category_coverage']}%")
        print(f"    Model Efficiency: {aggregate_metrics['model_efficiency']}%")
        print(f"    Reversion Rate: {aggregate_metrics['reversion_rate']}%")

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
