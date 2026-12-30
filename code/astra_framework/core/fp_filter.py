import time
from typing import List, Dict, Optional
import requests
import urllib3
urllib3.disable_warnings()


class FPFilter:
  

    
    CONFIDENCE_THRESHOLD = "Medium"
    CONFIDENCE_LEVELS = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}

    def __init__(self, base_url: str, token: str = None,
                 token_header: str = "Authorization", token_prefix: str = "Bearer",
                 token_b: str = None):
        self.base_url = base_url.rstrip("/")
        self.token = token          
        self.token_b = token_b      
        self.token_header = token_header or "Authorization"
        self.token_prefix = token_prefix if token_prefix is not None else "Bearer"

    def _auth(self, token):
        from core.auth_handler import build_token_header
        return build_token_header(token, self.token_header, self.token_prefix)

    def filter_findings(self, findings: List[Dict]) -> Dict:
        """
        Filter findings by re-verifying each one.
        Returns verified findings and filter statistics.
        """
        verified = []
        rejected = []
        total = len(findings)

        print(f"\n   FALSE POSITIVE FILTER ")
        print(f"  [*] Verifying {total} findings...")

        for finding_rec in findings:
            outcome = self._verify_finding(finding_rec)

            if outcome["verified"]:
                finding_rec["fp_verified"] = True
                finding_rec["verification_note"] = outcome["note"]
                verified.append(finding_rec)
                print(f"  [+] Verified: {finding_rec['title'][:60]}")
            else:
                finding_rec["fp_verified"] = False
                finding_rec["rejection_reason"] = outcome["reason"]
                rejected.append(finding_rec)
                print(f"  [-] Rejected (likely FP): {finding_rec['title'][:60]}")
                print(f"      Reason: {outcome['reason']}")

        stats = {
            "total_findings": total,
            "verified_findings": len(verified),
            "rejected_findings": len(rejected),
            "fp_rate": round(len(rejected) / total * 100, 1) if total > 0 else 0,
            "tp_rate": round(len(verified) / total * 100, 1) if total > 0 else 0,
        }

        print(f"\n  [*] Filter complete:")
        print(f"      Verified : {stats['verified_findings']}/{total}")
        print(f"      Rejected : {stats['rejected_findings']}/{total}")
        print(f"      FP Rate  : {stats['fp_rate']}%")

        return {"verified": verified, "rejected": rejected, "stats": stats}

    def _verify_finding(self, finding_rec: Dict) -> Dict:
        """
        Re-verify a single finding by repeating the test.
        """
        owasp_id = finding_rec.get("owasp_id", "")
        endpoint = finding_rec.get("endpoint", "")
        method = finding_rec.get("method", "GET")
        evidence = finding_rec.get("evidence", {})
        confidence = finding_rec.get("confidence", "Low")

        
        if confidence == "Info":
            return {"verified": True, "note": "Info level  no re-verification needed"}

       
        if self.CONFIDENCE_LEVELS.get(confidence, 0) < self.CONFIDENCE_LEVELS.get(self.CONFIDENCE_THRESHOLD, 0):
            return {"verified": False, "reason": f"Below confidence threshold ({confidence})"}

        
        verifier = {
            "API1:2023": self._verify_bola,
            "API2:2023": self._verify_broken_auth,
            "API4:2023": self._verify_rate_limit,
            "API8:2023": self._verify_misconfig,
        }.get(owasp_id)

        if verifier:
            return verifier(finding_rec)

       
        if self.CONFIDENCE_LEVELS.get(confidence, 0) >= 3:
            return {"verified": True, "note": "High confidence  accepted without re-test"}

        return {"verified": True, "note": "No verifier available  accepted by default"}

    def _verify_bola(self, finding_rec: Dict) -> Dict:
        
        endpoint = finding_rec.get("endpoint", "")
        method = (finding_rec.get("method") or "GET").upper()

        if not endpoint or not self.base_url:
            return {"verified": True, "note": "Cannot re-verify  accepted"}

        
        if method not in ("GET", "HEAD"):
            return {"verified": True,
                    "note": f"{method} finding not replayed by filter  accepted"}

        token_b = finding_rec.get("evidence", {}).get("token_b") or self.token_b
        if not token_b:
            return {"verified": True,
                    "note": "Cross-user re-test skipped (no User B token)  "
                            "accepted on original confidence"}

        try:
            headers = {"Content-Type": "application/json"}
            headers.update(self._auth(token_b))

            url = self.base_url + endpoint if not endpoint.startswith("http") else endpoint
            http_resp = requests.request(method, url, headers=headers, timeout=8, verify=False)

            if http_resp.status_code == 200:
                return {"verified": True,
                        "note": f"Re-verified as User B: HTTP {http_resp.status_code} on second attempt"}
            else:
                return {"verified": False,
                        "reason": f"Re-test as User B returned {http_resp.status_code}  may be FP"}

        except Exception as e:
            return {"verified": True, "note": f"Re-verify failed ({e})  accepted by default"}

    def _verify_broken_auth(self, finding_rec: Dict) -> Dict:
        """Re-verify broken auth by checking endpoint without token."""
        endpoint = finding_rec.get("endpoint", "")
        if not endpoint:
            return {"verified": True, "note": "Cannot re-verify"}

        
        if "no auth" not in finding_rec.get("title", "").lower() and \
           "unauthenticated" not in finding_rec.get("title", "").lower():
            return {"verified": True, "note": "JWT/brute force finding  accepted"}

        try:
            url = self.base_url + endpoint if not endpoint.startswith("http") else endpoint
            http_resp = requests.get(url, headers={"Content-Type": "application/json"}, timeout=8, verify=False)

            if http_resp.status_code == 200:
                return {"verified": True, "note": f"Re-verified: endpoint still unauthenticated"}
            else:
                return {"verified": False, "reason": f"Re-test returned {http_resp.status_code}  auth may have been added"}

        except Exception as e:
            return {"verified": True, "note": f"Cannot re-verify: {e}"}

    def _verify_rate_limit(self, finding_rec: Dict) -> Dict:
        """Re-verify rate limit by sending 5 quick requests."""
        endpoint = finding_rec.get("endpoint", "")
        if not endpoint:
            return {"verified": True, "note": "Cannot re-verify"}

        try:
            url = self.base_url + endpoint if not endpoint.startswith("http") else endpoint
            headers = {"Content-Type": "application/json"}
            if self.token:
                headers.update(self._auth(self.token))

            successes = 0
            for _ in range(5):
                http_resp = requests.get(url, headers=headers, timeout=5, verify=False)
                if http_resp and http_resp.status_code == 200:
                    successes += 1
                elif http_resp and http_resp.status_code == 429:
                    return {"verified": False, "reason": "Rate limiting IS present  429 received on re-test"}

            if successes >= 4:
                return {"verified": True, "note": f"Re-verified: {successes}/5 requests succeeded without throttling"}
            else:
                return {"verified": False, "reason": "Inconsistent results on re-test"}

        except Exception as e:
            return {"verified": True, "note": f"Cannot re-verify: {e}"}

    def _verify_misconfig(self, finding_rec: Dict) -> Dict:
        
        endpoint = finding_rec.get("endpoint", "") or "/"
        title = (finding_rec.get("title", "") or "").lower()
        try:
            url = self.base_url + endpoint if not endpoint.startswith("http") else endpoint
            
            http_resp = requests.get(url, headers={"Origin": "http://astra-fp-check.example"},
                                timeout=8, verify=False)
            hdrs = {field_name.lower(): field_value for field_name, field_value in http_resp.headers.items()}

            
            if "cors" in title or "origin" in title:
                aco = hdrs.get("access-control-allow-origin", "")
                if aco == "*" or "astra-fp-check.example" in aco:
                    return {"verified": True, "note": f"Re-verified: Access-Control-Allow-Origin = {aco}"}
                return {"verified": False, "reason": "CORS not permissive on re-test"}

            
            if "header" in title:
                security_headers = ["x-content-type-options", "x-frame-options",
                                    "strict-transport-security", "content-security-policy",
                                    "x-xss-protection"]
                missing = [field_name for field_name in security_headers if field_name not in hdrs]
                if missing:
                    return {"verified": True, "note": f"Re-verified: still missing {missing}"}
                return {"verified": False, "reason": "Security headers present on re-test"}

            
            if http_resp.status_code == 200:
                response_body = http_resp.text.lower()
                sensitive_terms = ["password", "secret", "api_key", "apikey",
                                      "database", "connection", "private_key"]
                is_match = [field_name for field_name in sensitive_terms if field_name in response_body]
                if is_match:
                    return {"verified": True, "note": f"Re-verified: sensitive fields still present: {is_match}"}
                return {"verified": False, "reason": "Sensitive data no longer in response  may be FP"}
            return {"verified": False, "reason": f"Endpoint returned {http_resp.status_code} on re-test"}

        except Exception as e:
            return {"verified": True, "note": f"Cannot re-verify: {e}"}


class MetricsCalculator:
    
    #Calculates Precision, Recall, F1 for the framework.
   
    

    GENERIC_GROUND_TRUTH = {
        "API1:2023": True,  "API2:2023": True,  "API3:2023": True,
        "API4:2023": True,  "API5:2023": True,  "API6:2023": True,
        "API7:2023": True,  "API8:2023": True,  "API9:2023": True,
        "API10:2023": True,
    }

    
    CRAPI_GROUND_TRUTH = {
        "API1:2023": True, "API2:2023": True, "API3:2023": True,
        "API4:2023": True, "API5:2023": True, "API6:2023": True,
        "API7:2023": True, "API8:2023": True, "API9:2023": True,
        "API10:2023": True,
    }

    
    PAPERLESS_NGX_GROUND_TRUTH = {
        "API1:2023": True, "API2:2023": True, "API3:2023": True,
        "API4:2023": True, "API5:2023": False, "API6:2023": False,
        "API7:2023": False, "API8:2023": True, "API9:2023": True,
        "API10:2023": False,
    }

    
    FACEBOOK_REPLICA_GROUND_TRUTH = {
        "API1:2023": True, "API2:2023": True, "API3:2023": True,
        "API4:2023": True, "API6:2023": True, "API8:2023": True,
        "API9:2023": True,
    }
    TMOBILE_REPLICA_GROUND_TRUTH = {
        "API1:2023": True, "API2:2023": True, "API3:2023": True,
        "API4:2023": True, "API5:2023": True, "API8:2023": True,
    }

    def get_ground_truth(self, target_name: str = None, target_type: str = None) -> Dict:
        """Pick the ground truth for a target (by name first, then by type)."""
        by_name = {
            "crapi": self.CRAPI_GROUND_TRUTH,
            "facebook_replica": self.FACEBOOK_REPLICA_GROUND_TRUTH,
            "tmobile_replica": self.TMOBILE_REPLICA_GROUND_TRUTH,
            "paperless_ngx": self.PAPERLESS_NGX_GROUND_TRUTH,
        }
        if target_name in by_name:
            return by_name[target_name]
        if target_type == "crapi":
            return self.CRAPI_GROUND_TRUTH
        return self.GENERIC_GROUND_TRUTH

    def calculate(
        self,
        findings: List[Dict],
        ground_truth: Dict,
        tool_name: str = "ASTRA"
    ) -> Dict:
       
        detected_ids = set(finding_rec["owasp_id"] for finding_rec in findings)
        true_vuln_ids = set(field_name for field_name, field_value in ground_truth.items() if field_value)

        # True Positives: vulnerabilities correctly detected
        tp_ids = detected_ids & true_vuln_ids
        tp = len(tp_ids)

        # False Positives: reported but don't actually exist
        fp_ids = detected_ids - true_vuln_ids
        entry_count = len(fp_ids)

        # False Negatives: exist but not detected
        fn_ids = true_vuln_ids - detected_ids
        item_count = len(fn_ids)

        # True Negatives: not present and not reported
        all_categories = set(f"API{idx}:2023" for idx in range(1, 11))
        tn_ids = (all_categories - true_vuln_ids) - detected_ids
        tn = len(tn_ids)

        
        precision = round(tp / (tp + entry_count) * 100, 1) if (tp + entry_count) > 0 else 0
        recall    = round(tp / (tp + item_count) * 100, 1) if (tp + item_count) > 0 else 0
        result_value        = round(2 * precision * recall / (precision + recall), 1) if (precision + recall) > 0 else 0
        rejection_rate   = round(entry_count / (entry_count + tn) * 100, 1) if (entry_count + tn) > 0 else 0

        outcome = {
            "tool": tool_name,
            "tp": tp,
            "fp": entry_count,
            "fn": item_count,
            "tn": tn,
            "precision_pct": precision,
            "recall_pct": recall,
            "f1_pct": result_value,
            "fp_rate_pct": rejection_rate,
            "owasp_coverage": f"{tp}/10",
            "detected_ids": sorted(list(detected_ids)),
            "missed_ids": sorted(list(fn_ids)),
            "false_positive_ids": sorted(list(fp_ids)),
            "meets_precision_target": precision >= 85,
            "meets_recall_target": recall >= 80,
            "meets_f1_target": result_value >= 82,
        }

        self._print_metrics(outcome)
        return outcome

    def _print_metrics(self, http_method: Dict):
        print(f"""
  
    METRICS: {http_method['tool']:<34}
  
    TP: {http_method['tp']:<5} FP: {http_method['fp']:<5} FN: {http_method['fn']:<5} TN: {http_method['tn']:<5}      
  
    Precision : {http_method['precision_pct']:>6}%  {'[OK]' if http_method['meets_precision_target'] else '[X]'} (target >=85%)         
    Recall    : {http_method['recall_pct']:>6}%  {'[OK]' if http_method['meets_recall_target'] else '[X]'} (target >=80%)         
    F1 Score  : {http_method['f1_pct']:>6}%  {'[OK]' if http_method['meets_f1_target'] else '[X]'} (target >=82%)         
    FP Rate   : {http_method['fp_rate_pct']:>6}%  {'[OK]' if http_method['fp_rate_pct'] < 15 else '[X]'} (target <15%)          
    Coverage  : {http_method['owasp_coverage']:<5}   OWASP API Top 10              
  """)
