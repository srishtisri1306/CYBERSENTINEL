import json
import logging
import re
import time
from dataclasses import dataclass, field
from typing import Any, Optional
import httpx

from .config import settings
from .database import log_activity

logger = logging.getLogger("cybersentry.tinyfish")


@dataclass
class TinyFishResult:
    ok: bool
    source: str
    url: str
    status: str
    data: Any = None
    run_id: Optional[str] = None
    num_of_steps: Optional[int] = None
    error: Optional[str] = None
    error_code: Optional[str] = None
    duration_ms: int = 0
    raw_response: dict[str, Any] = field(default_factory=dict)

    def to_meta(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "url": self.url,
            "status": self.status,
            "run_id": self.run_id,
            "num_of_steps": self.num_of_steps,
            "error": self.error,
            "duration_ms": self.duration_ms,
        }


def _extract_json_payload(raw_result: Any, _depth: int = 0) -> Any:
    """Parse TinyFish `result` whether it's already structured JSON, nested `result`, or text containing JSON."""
    if raw_result is None or _depth > 3:
        return raw_result
    if isinstance(raw_result, dict):
        # Unwrap single-key {"result": ...} wrapper that TinyFish sometimes returns
        if set(raw_result.keys()) == {"result"}:
            return _extract_json_payload(raw_result["result"], _depth + 1)
        return raw_result
    if isinstance(raw_result, list):
        return raw_result
    if isinstance(raw_result, str):
        text = raw_result.strip()
        if not text:
            return None
        fence_match = re.search(r"```(?:json)?\s*([\s\S]*?)\s*```", text, re.IGNORECASE)
        if fence_match:
            text = fence_match.group(1).strip()
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict) and set(parsed.keys()) == {"result"}:
                return _extract_json_payload(parsed["result"], _depth + 1)
            return parsed
        except json.JSONDecodeError:
            for opener, closer in [("{", "}"), ("[", "]")]:
                start = text.find(opener)
                end = text.rfind(closer)
                if start != -1 and end > start:
                    try:
                        return json.loads(text[start : end + 1])
                    except json.JSONDecodeError:
                        pass
            return {"raw_text": raw_result}
    return raw_result


class TinyFishService:
    def is_configured(self) -> bool:
        key = settings.tinyfish_api_key
        return bool(key and key != "your_tinyfish_api_key_here")

    async def run_automation(
        self,
        *,
        source: str,
        url: str,
        goal: str,
        browser_profile: str = "lite",
        max_steps: int = 25,
        max_duration_seconds: int = 120,
        output_schema: Optional[dict[str, Any]] = None,
    ) -> TinyFishResult:
        started = time.perf_counter()
        api_key = settings.tinyfish_api_key

        if not api_key or api_key == "your_tinyfish_api_key_here":
            err_msg = (
                "TINYFISH_API_KEY is not configured. Add your TinyFish API key to the .env file "
                "in the project root (TINYFISH_API_KEY=...) and retry."
            )
            log_activity("tinyfish_run", url, "error", "MISSING_API_KEY")
            return TinyFishResult(
                ok=False,
                source=source,
                url=url,
                status="CONFIGURATION_ERROR",
                error=err_msg,
                error_code="MISSING_API_KEY",
                duration_ms=int((time.perf_counter() - started) * 1000),
            )

        endpoint = f"{settings.TINYFISH_BASE_URL}{settings.TINYFISH_RUN_ENDPOINT}"
        headers = {
            "X-API-Key": api_key,
            "Content-Type": "application/json",
        }

        payload: dict[str, Any] = {
            "url": url,
            "goal": goal,
        }
        if output_schema:
            payload["output_schema"] = output_schema

        try:
            timeout = httpx.Timeout(
                connect=15.0,
                read=settings.TINYFISH_TIMEOUT_SECONDS,
                write=20.0,
                pool=15.0,
            )
            async with httpx.AsyncClient(timeout=timeout) as client:
                logger.info("TinyFish request -> source=%s url=%s", source, url)
                resp = await client.post(endpoint, headers=headers, json=payload)

                # If optional output_schema causes 400/403/422, fallback to minimal {url, goal}
                if resp.status_code in (400, 403, 422) and len(payload) > 2:
                    minimal_payload = {"url": url, "goal": goal}
                    resp = await client.post(endpoint, headers=headers, json=minimal_payload)

            elapsed_ms = int((time.perf_counter() - started) * 1000)

            if resp.status_code == 401:
                detail = ""
                try:
                    err_json = resp.json()
                    if isinstance(err_json.get("error"), dict):
                        code = err_json["error"].get("code") or ""
                        emsg = err_json["error"].get("message") or ""
                        detail = f"{code}: {emsg}".strip(": ")
                    else:
                        detail = str(err_json.get("error") or err_json.get("detail") or "")
                except Exception:
                    detail = ""
                prefix_ok = api_key.startswith("sk-tinyfish-")
                msg = (
                    f"TinyFish authentication failed (HTTP 401{f' - {detail}' if detail else ''}). "
                    f"Key check: len={len(api_key)}, valid_prefix={prefix_ok}. "
                    "Verify TINYFISH_API_KEY in .env or Vercel Environment Variables and redeploy."
                )
                log_activity("tinyfish_run", url, "error", f"HTTP_401 len={len(api_key)} prefix_ok={prefix_ok}")
                return TinyFishResult(
                    ok=False,
                    source=source,
                    url=url,
                    status="AUTH_ERROR",
                    error=msg,
                    error_code="HTTP_401",
                    duration_ms=elapsed_ms,
                )

            if resp.status_code == 403:
                detail = ""
                try:
                    err_json = resp.json()
                    if isinstance(err_json.get("error"), dict):
                        detail = err_json["error"].get("message") or str(err_json["error"])
                    else:
                        detail = str(err_json.get("error") or err_json.get("detail") or resp.text[:300])
                except Exception:
                    detail = resp.text[:300]
                msg = f"TinyFish permission denied (HTTP 403): {detail or 'Verify API key permissions.'}"
                log_activity("tinyfish_run", url, "error", f"HTTP_403: {detail[:150]}")
                return TinyFishResult(
                    ok=False,
                    source=source,
                    url=url,
                    status="FORBIDDEN",
                    error=msg,
                    error_code="HTTP_403",
                    duration_ms=elapsed_ms,
                )

            if resp.status_code == 402:
                msg = "TinyFish API credits exhausted (HTTP 402). Check your TinyFish account balance."
                log_activity("tinyfish_run", url, "error", "INSUFFICIENT_CREDITS")
                return TinyFishResult(
                    ok=False,
                    source=source,
                    url=url,
                    status="INSUFFICIENT_CREDITS",
                    error=msg,
                    error_code="INSUFFICIENT_CREDITS",
                    duration_ms=elapsed_ms,
                )

            if resp.status_code == 429:
                msg = "TinyFish rate limit reached (HTTP 429). Please wait briefly and try again."
                log_activity("tinyfish_run", url, "error", "RATE_LIMITED")
                return TinyFishResult(
                    ok=False,
                    source=source,
                    url=url,
                    status="RATE_LIMITED",
                    error=msg,
                    error_code="RATE_LIMITED",
                    duration_ms=elapsed_ms,
                )

            if resp.status_code >= 400:
                detail = ""
                try:
                    err_json = resp.json()
                    if isinstance(err_json.get("error"), dict):
                        detail = err_json["error"].get("message") or str(err_json["error"])
                    else:
                        detail = str(err_json.get("error") or err_json.get("detail") or resp.text[:300])
                except Exception:
                    detail = resp.text[:300]
                msg = f"TinyFish API returned HTTP {resp.status_code}: {detail}"
                log_activity("tinyfish_run", url, "error", msg[:200])
                return TinyFishResult(
                    ok=False,
                    source=source,
                    url=url,
                    status="API_ERROR",
                    error=msg,
                    error_code=f"HTTP_{resp.status_code}",
                    duration_ms=elapsed_ms,
                )

            try:
                body = resp.json()
            except ValueError as exc:
                msg = f"Malformed JSON response from TinyFish API: {exc}"
                log_activity("tinyfish_run", url, "error", "MALFORMED_JSON")
                return TinyFishResult(
                    ok=False,
                    source=source,
                    url=url,
                    status="MALFORMED_RESPONSE",
                    error=msg,
                    error_code="MALFORMED_RESPONSE",
                    duration_ms=elapsed_ms,
                )

            run_id = body.get("run_id")
            status = str(body.get("status") or "UNKNOWN").upper()
            num_steps = body.get("num_of_steps")
            api_error = body.get("error")
            parsed_data = _extract_json_payload(body.get("result"))

            if status not in ("COMPLETED", "SUCCESS", "SUCCEEDED") or api_error:
                err_msg = (
                    api_error.get("message") if isinstance(api_error, dict) else str(api_error)
                ) if api_error else f"TinyFish run ended with status {status}"
                log_activity("tinyfish_run", url, "error", f"{status}: {err_msg[:180]}")
                return TinyFishResult(
                    ok=False,
                    source=source,
                    url=url,
                    status=status,
                    data=parsed_data,
                    run_id=run_id,
                    num_of_steps=num_steps,
                    error=err_msg,
                    error_code="RUN_FAILED",
                    duration_ms=elapsed_ms,
                    raw_response=body,
                )

            if parsed_data is None:
                log_activity("tinyfish_run", url, "warning", "Completed with empty result")
                return TinyFishResult(
                    ok=False,
                    source=source,
                    url=url,
                    status="EMPTY_RESULT",
                    run_id=run_id,
                    num_of_steps=num_steps,
                    error="TinyFish run completed but returned no extractable result.",
                    error_code="EMPTY_RESULT",
                    duration_ms=elapsed_ms,
                    raw_response=body,
                )

            log_activity("tinyfish_run", url, "success", f"run_id={run_id} steps={num_steps}")
            return TinyFishResult(
                ok=True,
                source=source,
                url=url,
                status=status,
                data=parsed_data,
                run_id=run_id,
                num_of_steps=num_steps,
                duration_ms=elapsed_ms,
                raw_response=body,
            )

        except httpx.TimeoutException:
            elapsed_ms = int((time.perf_counter() - started) * 1000)
            msg = f"TinyFish request timed out after {int(settings.TINYFISH_TIMEOUT_SECONDS)}s for {url}."
            log_activity("tinyfish_run", url, "error", "TIMEOUT")
            return TinyFishResult(
                ok=False,
                source=source,
                url=url,
                status="TIMEOUT",
                error=msg,
                error_code="TIMEOUT",
                duration_ms=elapsed_ms,
            )
        except httpx.RequestError as exc:
            elapsed_ms = int((time.perf_counter() - started) * 1000)
            msg = f"Network error reaching TinyFish API: {exc}"
            log_activity("tinyfish_run", url, "error", "NETWORK_ERROR")
            return TinyFishResult(
                ok=False,
                source=source,
                url=url,
                status="NETWORK_ERROR",
                error=msg,
                error_code="NETWORK_ERROR",
                duration_ms=elapsed_ms,
            )
        except Exception as exc:
            elapsed_ms = int((time.perf_counter() - started) * 1000)
            msg = f"Unexpected error during TinyFish automation: {exc}"
            log_activity("tinyfish_run", url, "error", "UNEXPECTED_ERROR")
            return TinyFishResult(
                ok=False,
                source=source,
                url=url,
                status="ERROR",
                error=msg,
                error_code="UNEXPECTED_ERROR",
                duration_ms=elapsed_ms,
            )


tinyfish_service = TinyFishService()
