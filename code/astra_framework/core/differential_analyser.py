import json
from typing import Dict, Optional, Tuple
from difflib import SequenceMatcher


class DifferentialAnalyser:
    #Compares API responses from two different users 
    


    OWNERSHIP_FIELDS = [
        "user_id", "owner_id", "author_id", "created_by",
        "email", "username", "phone", "account_number",
        "facebook_id", "id", "uuid", "owner",
    ]

    def analyse(
        self,
        response_owner: dict,
        response_requester: dict,
        owner_profile: dict,
        requester_profile: dict,
    ) -> Dict:
       
        outcome = {
            "bola_confirmed": False,
            "confidence": "Low",
            "confidence_score": 0.0,
            "similarity_score": 0.0,
            "ownership_mismatch": False,
            "sensitive_fields_exposed": [],
            "evidence": {},
            "method": "differential_response_analysis",
            
        }

        if not response_owner or not response_requester:
            return outcome

        #  Similarity Score 
        similarity = self._calculate_similarity(response_owner, response_requester)
        outcome["similarity_score"] = round(similarity, 3)

       
        if similarity > 0.7:
            outcome["confidence_score"] += 0.4
            outcome["evidence"]["similarity_analysis"] = (
                f"Similarity score {similarity:.2%}  requester received "
                f"near-identical data to owner's resource"
            )

        #  Ownership Field Analysis 
        ownership_mismatch = self._check_ownership_fields(
            response_requester, owner_profile, requester_profile
        )
        outcome["ownership_mismatch"] = ownership_mismatch["found"]
        outcome["sensitive_fields_exposed"] = ownership_mismatch["fields"]

        if ownership_mismatch["found"]:
            outcome["bola_confirmed"] = True
            outcome["confidence_score"] += 0.5
            outcome["evidence"]["ownership_analysis"] = (
                f"Response contains owner's identifying fields: "
                f"{ownership_mismatch['fields']}  "
                f"requester received another user's data"
            )

        #  Data Exposure Scoring 
        sensitive_count = len(ownership_mismatch["fields"])
        if sensitive_count >= 3:
            outcome["confidence_score"] += 0.1

        
        score = outcome["confidence_score"]
        if score >= 0.8:
            outcome["confidence"] = "Critical"
        elif score >= 0.6:
            outcome["confidence"] = "High"
        elif score >= 0.4:
            outcome["confidence"] = "Medium"
        else:
            outcome["confidence"] = "Low"

        outcome["evidence"]["summary"] = (
            f"Differential analysis: similarity={similarity:.2%}, "
            f"ownership_mismatch={ownership_mismatch['found']}, "
            f"sensitive_fields={sensitive_count}, "
            f"confidence={outcome['confidence']}"
        )

        return outcome

    def _calculate_similarity(self, owner_resp: dict, requester_resp: dict) -> float:
        
        try:
            str_a = json.dumps(owner_resp, sort_keys=True, default=str)
            str_b = json.dumps(requester_resp, sort_keys=True, default=str)
            return SequenceMatcher(None, str_a, str_b).ratio()
        except Exception:
            return 0.0

    def _check_ownership_fields(
        self,
        http_resp: dict,
        owner_profile: dict,
        requester_profile: dict
    ) -> Dict:
       
        found_fields = []

        
        ownership_keys = {finding_rec.replace("_", "").replace("-", "").lower()
                          for finding_rec in self.OWNERSHIP_FIELDS} - {"id"}

        requester_vals = {str(field_value).strip().lower() for field_value in requester_profile.values()}

        def search(obj, depth=0):
            if depth > 5:
                return
            if isinstance(obj, dict):
                for field_name, field_value in obj.items():
                    normalised_key = str(field_name).replace("_", "").replace("-", "").lower()
                    if normalised_key in ownership_keys and not isinstance(field_value, (dict, list)):
                        field_text = str(field_value).strip().lower()
                        if field_text and field_text not in requester_vals:
                            
                            for id_key, owner_id_text in owner_profile.items():
                                if str(id_key).lower() == "id":
                                    continue
                                if field_text == str(owner_id_text).strip().lower():
                                    found_fields.append(f"{field_name}={field_value}")
                    search(field_value, depth + 1)
            elif isinstance(obj, list):
                for record_item in obj[:3]:
                    search(record_item, depth + 1)

        search(http_resp)
        return {
            "found": len(found_fields) > 0,
            "fields": list(set(found_fields)),
        }

    def compare_field_sets(self, owner_resp: dict, requester_resp: dict) -> Dict:
        
        if not isinstance(owner_resp, dict) or not isinstance(requester_resp, dict):
            return {}

        fields_a = set(owner_resp.keys())
        fields_b = set(requester_resp.keys())

        return {
            "only_in_a": list(fields_a - fields_b),
            "only_in_b": list(fields_b - fields_a),
            "in_both": list(fields_a & fields_b),
            "total_fields_a": len(fields_a),
            "total_fields_b": len(fields_b),
        }
