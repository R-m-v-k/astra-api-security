from __future__ import annotations

import ast
import json
import textwrap
import os
import re
import time
from dataclasses import dataclass
from typing import Dict, List, Optional

import requests

from mitigation.prompts import MODEL, SYSTEM_PROMPT

DEFAULT_URL = "https://api.groq.com/openai/v1/chat/completions"
RETRYABLE = {408, 429, 500, 502, 503, 504, 529}


_RETRY_HINT = re.compile(r"try again in\s+([0-9.]+)\s*s", re.IGNORECASE)
_RETRY_HINT_MS = re.compile(r"try again in\s+([0-9.]+)\s*ms", re.IGNORECASE)


class GroqError(RuntimeError):
    pass


class GroqQuotaExhausted(GroqError):
    """A DAILY quota is used up. Waiting seconds or minutes cannot fix this."""


_DAILY_LIMIT = re.compile(r"\((?:TPD|RPD)\)|per day|tokens per day|requests per day",
                          re.IGNORECASE)


@dataclass
class Fix:
    function_code: str
    target_function: str = ""
    explanation: str = ""
    imports_to_add: Optional[List[str]] = None
    confidence: str = "medium"


def _strip_fences(text: str) -> str:
    text = text.strip()
    fence = re.match(r"^```(?:json|python)?\s*\n(.*?)\n?```$", text, re.DOTALL)
    if fence:
        return fence.group(1).strip()
    return text


def _drop_stray_closers(code: str) -> str:
    """Remove a stray "}" or "]" the model sometimes appends after the function.

    In JSON mode the model can leak the closing brace of the JSON object into
    "function_code". Only a trailing closer that is itself the parse error is
    removed; anything else is left for the normal validation to reject."""
    for _ in range(3):
        try:
            ast.parse(textwrap.dedent(code))
            return code
        except SyntaxError as exc:
            stripped = code.rstrip()
            last_line = len(stripped.splitlines())
            if not (stripped.endswith(("}", "]")) and "unmatched" in (exc.msg or "")
                    and exc.lineno == last_line):
                return code
            code = stripped[:-1].rstrip() + chr(10)
    return code


def parse_fix(content: str) -> Fix:
    """Turn a model response into a Fix, tolerating fences and stray prose."""
    text = _strip_fences(content or "")
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", text, re.DOTALL)
        if not match:
            raise GroqError("the model did not return a JSON object")
        try:
            data = json.loads(match.group(0))
        except json.JSONDecodeError as exc:
            raise GroqError(f"could not parse the model's JSON: {exc}") from exc

    if not isinstance(data, dict):
        raise GroqError("the model returned JSON that is not an object "
                        f"({type(data).__name__})")

    code = data.get("function_code") or data.get("code") or ""
    if not isinstance(code, str) or not code.strip():
        raise GroqError("the model returned no 'function_code'")
    imports = data.get("imports_to_add") or []
    if isinstance(imports, str):
        imports = [imports]
    if not isinstance(imports, list):
        imports = []
    confidence = str(data.get("confidence", "medium")).lower()
    return Fix(
        function_code=_drop_stray_closers(code),
        target_function=str(data.get("target_function", "") or "").strip(),
        explanation=str(data.get("explanation", "")),
        imports_to_add=[str(i) for i in imports if str(i).strip()],
        confidence=confidence if confidence in ("high", "medium", "low") else "medium",
    )


def _retry_delay(body: str, header_hint: Optional[str], attempt: int) -> float:
    
    if header_hint:
        try:
            return min(90.0, max(1.0, float(header_hint)))
        except ValueError:
            pass
    match = _RETRY_HINT.search(body or "")
    if match:
        return min(90.0, max(1.0, float(match.group(1)) + 0.5))
    match = _RETRY_HINT_MS.search(body or "")
    if match:
        return min(90.0, float(match.group(1)) / 1000.0 + 0.5)
    return min(2 ** attempt, 10)


class GroqClient:
    def __init__(self, api_key: Optional[str] = None, model: str = MODEL,
                 url: str = DEFAULT_URL, timeout: int = 120, max_attempts: int = 4,
                 max_completion_tokens: int = 4096, min_interval: float = 5.0,
                 key_env: str = "GROQ_API_KEY", json_mode: bool = True,
                 token_param: str = "max_completion_tokens", label: str = "groq",
                 key_file: Optional[str] = None, failover_after: int = 3):
        self.key_env = key_env
        self.api_key = self.resolve_key(api_key, key_env, key_file)
        if not self.api_key:
            where = f"the environment variable {key_env}"
            if key_file:
                where += f" or the key file {key_file}"
            raise GroqError(f"no API key found in {where}.")
        self.json_mode = json_mode
        self.token_param = token_param
        self.label = label
        self.quota_exhausted = ""
        self.fallback: Optional["GroqClient"] = None
        self.model = model
        self.url = url
        self.timeout = timeout
        self.max_attempts = max_attempts
        self.max_completion_tokens = max_completion_tokens
        self.failover_after = max(1, int(failover_after))
        self.consecutive_failures = 0
        self.degraded = False
        self.min_interval = min_interval
        self._last_call = 0.0
        self.calls = 0
        self.rate_limited = 0
        self.prompt_tokens = 0
        self.completion_tokens = 0

    @staticmethod
    def resolve_key(api_key: Optional[str], key_env: str,
                    key_file: Optional[str]) -> str:
        
        if api_key and api_key.strip():
            return api_key.strip()
        from_env = os.environ.get(key_env, "")
        if from_env.strip():
            return from_env.strip()
        if key_file:
            path = os.path.abspath(os.path.expanduser(key_file))
            try:
                with open(path, "r", encoding="utf-8") as handle:
                    lines = [line.strip() for line in handle.read().splitlines()]
            except OSError:
                return ""
            for line in lines:
                
                if line and not line.startswith("#"):
                    return line
        return ""

    @property
    def unusable(self) -> bool:
        if self.fallback is not None and not self.fallback.unusable:
            return False
        return bool(self.quota_exhausted or self.degraded)

    

    def _pace(self) -> None:
        if not self.min_interval:
            return
        wait = self.min_interval - (time.monotonic() - self._last_call)
        if wait > 0:
            time.sleep(wait)

    def _post(self, payload: Dict) -> Dict:
        headers = {"Authorization": f"Bearer {self.api_key}",
                   "Content-Type": "application/json"}
        last_error = ""
        if self.quota_exhausted:
            raise GroqQuotaExhausted(self.quota_exhausted)
        for attempt in range(1, self.max_attempts + 1):
            self._pace()
            try:
                response = requests.post(self.url, headers=headers, json=payload,
                                         timeout=self.timeout)
            except requests.RequestException as exc:
                last_error = f"network error: {exc.__class__.__name__}"
            else:
                if response.status_code == 200:
                    self._last_call = time.monotonic()
                    return response.json()
                detail = ""
                try:
                    detail = json.dumps(response.json())[:400]
                except ValueError:
                    detail = response.text[:400]
                last_error = f"HTTP {response.status_code}: {detail}"
                if response.status_code == 429:
                    self.rate_limited += 1
                    if _DAILY_LIMIT.search(detail):
                        
                        self.quota_exhausted = (
                            "the DAILY quota is used up (" + detail[:220] + "). Wait for "
                            "the daily reset, upgrade the plan, or switch provider with "
                            "--api-url / --key-env / --model.")
                        print(f"    [{self.label}] {self.quota_exhausted}", flush=True)
                        raise GroqQuotaExhausted(self.quota_exhausted)
                if response.status_code in (401, 402, 403):
                    self.quota_exhausted = (
                        f"HTTP {response.status_code} - this provider refuses "
                        f"the key or the account (" + detail[:220] + "). "
                        "Retrying cannot fix this; switch provider with "
                        "--api-url / --key-env / --model, or fix the account "
                        "(right key, payment method, a tier that allows API "
                        "access).")
                    print(f"    [{self.label}] {self.quota_exhausted}", flush=True)
                    raise GroqQuotaExhausted(self.quota_exhausted)
                if response.status_code in (400, 404):
                    break
                if response.status_code not in RETRYABLE:
                    break
                if attempt == self.max_attempts:
                    break
                delay = _retry_delay(detail, response.headers.get("Retry-After"), attempt)
                self._last_call = time.monotonic()
                print(f"    [{self.label}] HTTP {response.status_code}; waiting {delay:.1f}s "
                      f"(attempt {attempt}/{self.max_attempts})", flush=True)
                time.sleep(delay)
                continue
            if attempt < self.max_attempts:
                time.sleep(min(2 ** attempt, 10))
        raise GroqError(f"{self.label} request failed after {self.max_attempts} attempt(s) - {last_error}")

    def _usage(self, data: Dict) -> None:
        usage = data.get("usage") or {}
        self.prompt_tokens += int(usage.get("prompt_tokens") or 0)
        self.completion_tokens += int(usage.get("completion_tokens") or 0)

    def complete(self, user_prompt: str, system_prompt: str = SYSTEM_PROMPT,
                 json_mode: bool = True) -> str:
        
        if (self.quota_exhausted or self.degraded) and self.fallback is not None:
            return self.fallback.complete(user_prompt, system_prompt, json_mode)
        try:
            content = self._complete_once(user_prompt, system_prompt, json_mode)
        except GroqQuotaExhausted:
            self.consecutive_failures = self.failover_after
            if self.fallback is None:
                raise
            return self._hand_off(user_prompt, system_prompt, json_mode)
        except GroqError:
            self.consecutive_failures += 1
            if self.consecutive_failures >= self.failover_after \
                    and self.fallback is not None:
                return self._hand_off(user_prompt, system_prompt, json_mode)
            raise
        self.consecutive_failures = 0
        return content

    def _hand_off(self, user_prompt: str, system_prompt: str,
                  json_mode: bool) -> str:
        
        self.degraded = True
        print(f"    [{self.label}] switching to fallback model "
              f"{self.fallback.model} for the rest of this run", flush=True)
        return self.fallback.complete(user_prompt, system_prompt, json_mode)

    def _complete_once(self, user_prompt: str, system_prompt: str = SYSTEM_PROMPT,
                       json_mode: bool = True) -> str:
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": 0,
            self.token_param: self.max_completion_tokens,
        }
        if json_mode and self.json_mode:
            payload["response_format"] = {"type": "json_object"}

        data = self._post(payload)
        self.calls += 1
        self._usage(data)

        choices = data.get("choices") or []
        if not choices:
            raise GroqError("the model returned no choices")
        choice = choices[0]
        if choice.get("finish_reason") == "length":
            raise GroqError("the model ran out of tokens before finishing the function")
        message = choice.get("message") or {}
        content = (message.get("content") or "").strip()
        if not content:
            
            reasoning = (message.get("reasoning") or "")[-200:]
            raise GroqError(f"the model returned no content (reasoning tail: {reasoning!r})")
        return content

    def complete_fix(self, user_prompt: str, system_prompt: str = SYSTEM_PROMPT) -> Fix:
        return parse_fix(self.complete(user_prompt, system_prompt, json_mode=True))

    def summary(self) -> str:
        text = (f"{self.calls} model call(s), {self.prompt_tokens} prompt tokens, "
                f"{self.completion_tokens} completion tokens, "
                f"{self.rate_limited} rate-limit wait(s)")
        if self.degraded:
            text += "; DEGRADED - stopped serving mid-run"
        if self.fallback is not None and (self.fallback.calls or self.fallback.degraded):
            text += f"; fallback {self.fallback.model}: {self.fallback.summary()}"
        return text
