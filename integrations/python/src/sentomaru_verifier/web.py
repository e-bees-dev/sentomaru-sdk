"""Plano 46 / W-B02 (#601) + W-B10 + W-B15 (#607): Shield Web parity and context-aware rate limiting for Python backends.
Zero third-party dependencies (stdlib only). Covers CspRelay, WebPolicyEvaluator (v1/v2 + per-operation fail-open/fail-closed),
WebSessionGuard helpers, WebLoginFraudReporter (with subjectLabel), and sliding-window ContextRateLimiter.
"""
from __future__ import annotations

import base64
from collections import deque
from dataclasses import dataclass
import hashlib
import hmac
import json
import math
import re
import threading
import time
from typing import Any, Callable, Iterable, Mapping
import urllib.error
import urllib.parse
import urllib.request


def web_device_id(tenant_part: str = "-", user_part: str = "-", browser_class: str = "web") -> str:
    """``web-`` + 32 hex of SHA-256; a blank part falls back, ``|`` becomes ``_``, nothing is trimmed (the .NET form)."""
    clean = lambda s, fallback: s.replace("|", "_") if s and s.strip() else fallback
    raw = f"{clean(tenant_part, '-')}|{clean(user_part, '-')}|{clean(browser_class, 'web')}"
    return "web-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def pseudonymize_ref(hmac_key: str, domain: str, *parts: str) -> str:
    """43 base64url characters of HMAC-SHA256 over ``domain|part|part`` (the .NET ``SentomaruWebPseudonym.Derive``)."""
    if not hmac_key or not hmac_key.strip() or not domain or not domain.strip():
        raise ValueError("hmac_key and domain are required")
    if not parts or not all(isinstance(p, str) for p in parts):
        raise ValueError("every part must be a string")
    digest = hmac.new(hmac_key.encode("utf-8"), f"{domain}|{'|'.join(parts)}".encode("utf-8"), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


_JA4_SHAPE = re.compile(r"[0-9a-z]{10}_[0-9a-f]{12}_[0-9a-f]{12}")
_ANTI_ATO_KEYS = ("leakedCredentialHit", "ja4Automation", "ja4Fingerprint", "asnDatacenterOrTor", "cdpAutomation")


def anti_ato_web_signals(signals: Mapping[str, Any] | None) -> dict[str, Any] | None:
    """Plano 46 / W-B11 + W-B12 (#608, porte #635): keeps only the Anti-ATO members of Fraud contract v1.2 the backend really declared.

    Wire names (camelCase). A ``None`` or absent value is left out (never sent as ``False``); a text or a number is not a boolean; a
    ``ja4Fingerprint`` outside the JA4 shape is dropped. Returns ``None`` when nothing is left. Same behaviour as Node ``antiAtoWebSignals``.
    """
    if not isinstance(signals, Mapping):
        return None
    out: dict[str, Any] = {}
    for key in _ANTI_ATO_KEYS:
        value = signals.get(key)
        if key == "ja4Fingerprint":
            if isinstance(value, str) and _JA4_SHAPE.fullmatch(value):
                out[key] = value
        elif isinstance(value, bool):
            out[key] = value
    return out or None


def leaked_credential_signal(result: Mapping[str, Any] | None) -> dict[str, bool] | None:
    """Fail-open (#608, ExampleBackend#1819): a leaked-credential check that did not complete (``checked`` not ``True``) declares nothing, never
    "not leaked"; only the boolean ``compromised`` goes out, as ``leakedCredentialHit``."""
    if not isinstance(result, Mapping) or result.get("checked") is not True or not isinstance(result.get("compromised"), bool):
        return None
    return {"leakedCredentialHit": result["compromised"]}


_EDGE_PROVIDERS = frozenset({"cloudflare", "aws-cloudfront", "fastly-compute", "envoy", "nginx"})
_EDGE_PROVIDER_ALIASES = {"cloudfront": "aws-cloudfront", "fastly": "fastly-compute"}
_EDGE_SECRET = re.compile(r"[!-~]{16,512}")
_ASN_TEXT = re.compile(r"[0-9]{1,10}")


def _canonical_provider(value: Any) -> str:
    text = str(value if value is not None else "").strip().lower()
    return _EDGE_PROVIDER_ALIASES.get(text, text)


def _header_values(headers: Any, name: str) -> list[Any]:
    """Every value of ``name`` (case-insensitive): a mapping of name to text or list of texts, or an object with ``get_all``."""
    if hasattr(headers, "get_all"):
        return list(headers.get_all(name) or [])
    values: list[Any] = []
    for key, value in headers.items():
        if isinstance(key, str) and key.lower() == name:
            values.extend(value if isinstance(value, (list, tuple)) else [value])
    return values


def edge_web_signals(
    headers: Any,
    *,
    trust_edge_headers: bool = False,
    shared_secret: str | None = None,
    trusted_providers: Iterable[str] = (),
    datacenter_or_tor_asns: Iterable[int] = (),
) -> dict[str, Any] | None:
    """Plano 46 / W-B12 + W-B14 (#608/#609, porte #635): maps the ``X-Sentomaru-Edge-*`` headers of the edge connectors to Anti-ATO web
    signals, ONLY when the integrator trusts its edge (``trust_edge_headers``, default ``False``) and the provider is listed: a client
    reaching the origin without the edge can forge them. The switch alone is not trust: the request must carry exactly one
    ``X-Sentomaru-Edge-Auth`` equal (fixed time) to ``shared_secret`` (16 to 512 visible ASCII, the value configured on the connector);
    with the switch on and no valid secret nothing is read (fail closed). The JA4 text goes as ``ja4Fingerprint`` (the server matches its
    curated table); an ASN declares ``asnDatacenterOrTor: True`` only when it is in the integrator's own list (no list is downloaded),
    otherwise nothing. Providers are the names the connectors stamp; ``cloudfront`` and ``fastly`` are aliases. Same behaviour as Node
    ``edgeWebSignals`` and the .NET adapter 4.37.0.
    """
    providers = [_canonical_provider(p) for p in trusted_providers]
    if not trust_edge_headers or headers is None or not providers:
        return None
    if not isinstance(shared_secret, str) or not _EDGE_SECRET.fullmatch(shared_secret):
        return None

    def single(name: str, limit: int) -> str | None:
        values = _header_values(headers, name)
        if len(values) != 1 or not isinstance(values[0], str):
            return None
        value = values[0]
        return value if 0 < len(value) <= limit and "," not in value else None

    auth = single("x-sentomaru-edge-auth", 512)
    if auth is None:
        return None
    digest = lambda v: hashlib.sha256(v.encode("utf-8")).digest()
    if not hmac.compare_digest(digest(auth), digest(shared_secret)):
        return None
    stamped = single("x-sentomaru-edge-provider", 64)
    provider = _canonical_provider(stamped.strip()) if stamped is not None else None
    if not provider or provider not in _EDGE_PROVIDERS or provider not in providers:
        return None
    ja4 = single("x-sentomaru-edge-ja4", 64)
    asn_text = single("x-sentomaru-edge-asn", 64)
    asn_text = asn_text.strip() if asn_text is not None else None
    asn = int(asn_text) if asn_text and _ASN_TEXT.fullmatch(asn_text) else 0
    listed = set()
    for entry in datacenter_or_tor_asns:
        try:
            listed.add(int(entry))
        except (TypeError, ValueError):
            continue
    return anti_ato_web_signals({
        "ja4Fingerprint": ja4.strip() if ja4 is not None else None,
        "asnDatacenterOrTor": True if asn > 0 and asn in listed else None,
    })


@dataclass(frozen=True)
class WebPolicyOutcome:
    outcome: str
    status: int = 0
    requires_step_up: bool = False
    fail_closed_triggered: bool = False
    response: dict[str, Any] | None = None


def is_advisory_answer(data: Any) -> bool:
    """The advisory answer of the web evaluation: ``advisory: true``, ``mode: "shadow"`` and a non-empty ``recommendation``."""
    return (isinstance(data, dict) and data.get("advisory") is True and data.get("mode") == "shadow"
            and isinstance(data.get("recommendation"), str) and len(data["recommendation"]) > 0)


def is_enforced_answer(data: Any) -> bool:
    """The enforced answer of contract v2: ``advisory: false``, ``mode: "enforce"``, ``recommendation: "challenge"``, ``challengeKind: "step_up"``.

    Valid only to a call that sent ``Sentomaru-Web-Contract: 2``; the server sends no ``enforced`` field.
    """
    return (isinstance(data, dict) and data.get("advisory") is False and data.get("mode") == "enforce"
            and data.get("recommendation") == "challenge" and data.get("challengeKind") == "step_up")


class WebShieldClient:
    """Shield Web client for Python backends with per-operation resilience (`fail-open` vs `fail-closed`, OWASP A10:2025)."""

    def __init__(
        self,
        base_address: str,
        org: str,
        app: str,
        env: str,
        workload_token: str,
        *,
        accept_enforce: bool = False,
        timeout_seconds: float = 3.0,
        operation_resilience: dict[str, str] | None = None,
        opener: Callable[[urllib.request.Request, float], tuple[int, bytes]] | None = None,
    ) -> None:
        if not all((base_address, org, app, env, workload_token)):
            raise ValueError("base_address, org, app, env and workload_token are required")
        self._base = f"{base_address.rstrip('/')}/v1/{urllib.parse.quote(org, safe='')}/{urllib.parse.quote(app, safe='')}/{urllib.parse.quote(env, safe='')}"
        self._token = workload_token
        self._accept_enforce = accept_enforce
        self._timeout = max(0.1, min(30.0, float(timeout_seconds)))
        self._resilience = dict(operation_resilience or {})
        self._opener = opener or self._default_open

    @staticmethod
    def _default_open(req: urllib.request.Request, timeout: float) -> tuple[int, bytes]:
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return int(resp.status), resp.read()
        except urllib.error.HTTPError as err:
            return int(err.code), err.read()

    def _post_json(self, path: str, payload: dict[str, Any], extra_headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any] | None]:
        headers = {
            "Authorization": f"Bearer {self._token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            **(extra_headers or {}),
        }
        req = urllib.request.Request(f"{self._base}{path}", data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST")
        status, raw = self._opener(req, self._timeout)
        try:
            data = json.loads(raw.decode("utf-8")) if raw else None
        except (ValueError, UnicodeDecodeError):
            data = None
        return status, data

    def relay_csp_report(self, raw_report: str | dict[str, Any], content_type: str = "application/csp-report") -> tuple[bool, int]:
        body = raw_report.encode("utf-8") if isinstance(raw_report, str) else json.dumps(raw_report).encode("utf-8")
        req = urllib.request.Request(
            f"{self._base}/web/csp-reports",
            data=body,
            headers={"Authorization": f"Bearer {self._token}", "Content-Type": content_type},
            method="POST",
        )
        try:
            status, _ = self._opener(req, self._timeout)
            return 200 <= status < 300, status
        except Exception:
            return False, 0

    def evaluate_web_policy(
        self,
        operation: str,
        signals: list[dict[str, str]],
        *,
        resilience_mode: str | None = None,
    ) -> WebPolicyOutcome:
        mode = resilience_mode or self._resilience.get(operation, "fail-open")
        fail_closed = mode == "fail-closed"
        try:
            extra = {"Sentomaru-Web-Contract": "2"} if self._accept_enforce else None
            status, data = self._post_json("/web/evaluations", {"operation": operation, "signals": signals}, extra)
            if not (200 <= status < 300) or not isinstance(data, dict):
                return WebPolicyOutcome("http_error" if status > 0 else "error", status, fail_closed, fail_closed, None)
            enforced = is_enforced_answer(data)
            if not (is_advisory_answer(data) or (extra is not None and enforced)):
                return WebPolicyOutcome("invalid_response", 502, fail_closed, fail_closed, None)
            return WebPolicyOutcome("enforced" if enforced else "200", status, enforced, False, data)
        except TimeoutError:
            return WebPolicyOutcome("timeout", 0, fail_closed, fail_closed, None)
        except Exception:
            return WebPolicyOutcome("error", 0, fail_closed, fail_closed, None)

    def register_web_session_key(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any] | None]:
        return self._post_json("/web/session-keys", payload)

    def delete_web_session_key(self, session_ref: str) -> tuple[bool, int]:
        req = urllib.request.Request(
            f"{self._base}/web/session-keys/{urllib.parse.quote(session_ref, safe='')}",
            headers={"Authorization": f"Bearer {self._token}"},
            method="DELETE",
        )
        try:
            status, _ = self._opener(req, self._timeout)
        except Exception:
            return False, 0
        return 200 <= status < 300, status

    def issue_web_session_nonce(self, session_ref: str) -> tuple[int, dict[str, Any] | None]:
        return self._post_json("/web/session-nonces", {"sessionRef": session_ref})

    def check_web_session_proof(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any] | None]:
        return self._post_json("/web/session-proofs", payload)

    def report_web_login_fraud(
        self,
        subject_id: str,
        operation: str,
        *,
        subject_label: str | None = None,
        tenant_id: str | None = None,
        browser_class: str = "web",
        challenge_result: str | None = None,
        session_signals: dict[str, Any] | None = None,
        transaction_id: str | None = None,
        anti_ato_signals: Mapping[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any] | None]:
        body: dict[str, Any] = {
            "deviceId": web_device_id(tenant_id or "-", subject_id, browser_class),
            "subjectId": subject_id,
            "context": {"platform": "web", "operation": operation},
        }
        if subject_label and subject_label.strip():
            body["subjectLabel"] = subject_label.strip()
        if transaction_id:
            body["transactionId"] = transaction_id
        if session_signals:
            body["sessionSignals"] = session_signals
        if challenge_result:
            body["webSignals"] = {"challengeResult": challenge_result}
        # #608 (porte #635): Anti-ATO members (contract v1.2), filtered; see anti_ato_web_signals, leaked_credential_signal and edge_web_signals.
        anti_ato = anti_ato_web_signals(anti_ato_signals)
        if anti_ato:
            body["webSignals"] = {**body.get("webSignals", {}), **anti_ato}
        try:
            return self._post_json("/fraud/evaluate", body)
        except Exception:
            return 0, None


@dataclass(frozen=True)
class RateLimitDecision:
    allowed: bool
    would_block: bool
    mode: str
    count: int
    limit: int
    retry_after_seconds: int


class ContextRateLimiter:
    """Thread-safe sliding-window rate limiter keyed by (tenant, subject, session, operation).

    Bounded: at most ``MAX_KEYS`` live keys (a new key over the cap is answered as would-block and never
    stored), expired buckets are swept when the cap is reached, and the key is a SHA-256 of the four parts,
    so no raw subject or session id stays in memory. In-process only: each process keeps its own window.
    """

    MAX_KEYS = 100_000

    def __init__(
        self,
        *,
        limit: int = 60,
        window_seconds: float = 60.0,
        mode: str = "observe",
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._limit = max(1, int(limit))
        self._window = max(1.0, float(window_seconds))
        self._mode = "enforce" if mode == "enforce" else "observe"
        self._clock = clock
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def check(self, *, tenant: str = "-", subject: str = "-", session: str = "-", operation: str = "default") -> RateLimitDecision:
        clean = lambda v: (v or "-").replace("|", "_")
        key = hashlib.sha256(f"{clean(tenant)}|{clean(subject)}|{clean(session)}|{clean(operation)}".encode("utf-8")).hexdigest()
        now = self._clock()
        cutoff = now - self._window
        with self._lock:
            hits = self._buckets.get(key)
            if hits is None:
                if len(self._buckets) >= self.MAX_KEYS:
                    self._sweep(cutoff)
                if len(self._buckets) >= self.MAX_KEYS:
                    return RateLimitDecision(self._mode == "observe", True, self._mode, 0, self._limit, max(1, math.ceil(self._window)))
                hits = self._buckets[key] = deque()
            while hits and hits[0] <= cutoff:
                hits.popleft()
            would_block = len(hits) >= self._limit
            if not would_block:
                hits.append(now)
            retry = max(1, math.ceil(hits[0] + self._window - now)) if would_block and hits else 0
            allowed = True if self._mode == "observe" else not would_block
            return RateLimitDecision(allowed, would_block, self._mode, len(hits), self._limit, retry)

    def _sweep(self, cutoff: float) -> None:
        """Drops every bucket whose newest hit is outside the window (called under the lock, only at the cap)."""
        for stale in [k for k, hits in self._buckets.items() if not hits or hits[-1] <= cutoff]:
            del self._buckets[stale]

    @property
    def key_count(self) -> int:
        with self._lock:
            return len(self._buckets)
