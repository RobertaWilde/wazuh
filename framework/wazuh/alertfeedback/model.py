"""Data model, request validation and key derivation for the false-positive
feedback closed loop.

The module is intentionally limited to the Python standard library so the
alert pipeline can import it in the Wazuh framework runtime without installing
anything.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import re
from dataclasses import dataclass
from typing import Any, Callable, Mapping

# Hard operational bounds. They are defensive limits on attacker-controlled
# feedback payloads and on the amount of state a single component instance can
# hold; callers may lower ``max_entries`` but never raise it past
# :data:`ABSOLUTE_MAX_ENTRIES`.
ABSOLUTE_MAX_ENTRIES = 200_000
DEFAULT_MAX_ENTRIES = 10_000
DEFAULT_MAX_REQUEST_RECORDS = 40_000
MAX_KEY_LENGTH = 256
MAX_RULE_ID_LENGTH = 64
MAX_ANALYST_LENGTH = 128
MAX_NOTE_LENGTH = 1024
MAX_REQUEST_ID_LENGTH = 128
MIN_TTL_SECONDS = 1.0
# A windowed suppression must be finite and bounded: a forged "suppress forever"
# request cannot pin the table or silence a rule indefinitely.
MAX_TTL_SECONDS = 30 * 24 * 60 * 60
DEFAULT_WINDOW_TTL_SECONDS = 3_600.0
MAX_REJECTION_RECORDS = 2_000
MAX_AUDIT_EVENTS = 10_000


class Kind:
    """Suppression granularity of a feedback entry."""

    SINGLE = "single"
    RULE = "rule"
    WINDOW = "window"

    ALL = (SINGLE, RULE, WINDOW)


# Chinese aliases are accepted so the analyst console and the operation runbook
# can send the same vocabulary used in the requirement.
KIND_ALIASES = {
    "single": Kind.SINGLE,
    "single_alert": Kind.SINGLE,
    "single alert": Kind.SINGLE,
    "单条": Kind.SINGLE,
    "单条抑制": Kind.SINGLE,
    "单告警": Kind.SINGLE,
    "rule": Kind.RULE,
    "rule_level": Kind.RULE,
    "rule-level": Kind.RULE,
    "规则": Kind.RULE,
    "规则级": Kind.RULE,
    "规则级抑制": Kind.RULE,
    "window": Kind.WINDOW,
    "time_window": Kind.WINDOW,
    "time-window": Kind.WINDOW,
    "windowed": Kind.WINDOW,
    "时间窗": Kind.WINDOW,
    "时间窗口": Kind.WINDOW,
    "时间窗抑制": Kind.WINDOW,
    "窗口": Kind.WINDOW,
}


class Code:
    """Stable result/rejection codes used by metrics, audit and callers."""

    ACCEPTED = "accepted"
    DUPLICATE = "duplicate"
    INVALID_REQUEST = "invalid_request"
    INVALID_KIND = "invalid_kind"
    INVALID_FIELD = "invalid_field"
    MISSING_TARGET = "missing_target"
    OUT_OF_RANGE = "out_of_range"
    FORGED_CREDENTIAL = "forged_credential"
    TABLE_FULL = "table_full"
    NOT_FOUND = "not_found"
    INTERNAL_ERROR = "internal_error"


# match-key namespaces. The prefix makes the three granularities live in one
# flat index without collisions.
def single_alert_key(alert_id: str) -> str:
    return f"single:alert:{alert_id}"


def single_fingerprint_key(fingerprint: str) -> str:
    return f"single:fp:{fingerprint}"


def rule_key(rule_id: str) -> str:
    return f"rule:{rule_id}"


def window_key(signature: str) -> str:
    return f"window:sig:{signature}"


_KEY_RE = re.compile(r"^[A-Za-z0-9_.:|\-/]{1,256}$")
_RULE_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")


class FeedbackValidationError(ValueError):
    """Raised internally when a feedback request fails validation."""

    def __init__(self, code: str, message: str, field: str | None = None):
        super().__init__(message)
        self.code = code
        self.field = field
        self.message = message


def clean_text(value: Any, field_name: str, *, max_length: int,
               pattern: re.Pattern[str] | None = None,
               coerce_number: bool = False) -> str:
    """Validate and normalize a string field from an untrusted request."""

    if isinstance(value, bool):
        raise FeedbackValidationError(Code.INVALID_FIELD,
                                       f"字段 {field_name} 不能是布尔值", field_name)
    if isinstance(value, int):
        if not coerce_number:
            raise FeedbackValidationError(Code.INVALID_FIELD,
                                           f"字段 {field_name} 必须是字符串", field_name)
        value = str(value)
    elif isinstance(value, float):
        if not math.isfinite(value):
            raise FeedbackValidationError(Code.INVALID_FIELD,
                                          f"字段 {field_name} 不是有限数值", field_name)
        raise FeedbackValidationError(Code.INVALID_FIELD,
                                       f"字段 {field_name} 必须是字符串", field_name)
    elif not isinstance(value, str):
        raise FeedbackValidationError(Code.INVALID_FIELD,
                                      f"字段 {field_name} 必须是字符串", field_name)

    cleaned = value.strip()
    if not cleaned:
        raise FeedbackValidationError(Code.INVALID_FIELD,
                                       f"字段 {field_name} 不能为空", field_name)
    if len(cleaned) > max_length:
        raise FeedbackValidationError(Code.INVALID_FIELD,
                                      f"字段 {field_name} 超过长度上限 {max_length}",
                                      field_name)
    if _CONTROL_CHARS_RE.search(cleaned):
        raise FeedbackValidationError(Code.INVALID_FIELD,
                                      f"字段 {field_name} 含控制字符", field_name)
    if pattern is not None and not pattern.match(cleaned):
        raise FeedbackValidationError(Code.INVALID_FIELD,
                                       f"字段 {field_name} 含非法字符", field_name)
    return cleaned


def normalize_kind(value: Any) -> str:
    if not isinstance(value, str):
        raise FeedbackValidationError(Code.INVALID_KIND, "抑制类型 kind 必须是字符串", "kind")
    kind = KIND_ALIASES.get(value.strip().lower())
    if kind is None:
        raise FeedbackValidationError(Code.INVALID_KIND,
                                      f"未知抑制类型 kind={value!r}", "kind")
    return kind


def resolve_window_ttl(request: Mapping[str, Any], now: float) -> tuple[float, float]:
    """Return ``(expires_at, ttl_seconds)`` for a window request."""

    ttl = request.get("ttl_seconds", request.get("ttl"))
    if ttl is not None:
        if isinstance(ttl, bool) or not isinstance(ttl, (int, float)):
            raise FeedbackValidationError(Code.INVALID_FIELD,
                                          "ttl_seconds 必须是数值", "ttl_seconds")
        ttl_value = float(ttl)
        if not math.isfinite(ttl_value):
            raise FeedbackValidationError(Code.OUT_OF_RANGE,
                                          "ttl_seconds 必须是有限数值", "ttl_seconds")
        if ttl_value < MIN_TTL_SECONDS or ttl_value > MAX_TTL_SECONDS:
            raise FeedbackValidationError(
                Code.OUT_OF_RANGE,
                f"ttl_seconds 必须在 [{MIN_TTL_SECONDS:g}, {MAX_TTL_SECONDS:g}] 内",
                "ttl_seconds")
        return now + ttl_value, ttl_value

    expires_at = request.get("expires_at")
    if expires_at is not None:
        if isinstance(expires_at, bool) or not isinstance(expires_at, (int, float)):
            raise FeedbackValidationError(Code.INVALID_FIELD,
                                          "expires_at 必须是 epoch 秒数值", "expires_at")
        expiry = float(expires_at)
        if not math.isfinite(expiry):
            raise FeedbackValidationError(Code.OUT_OF_RANGE,
                                          "expires_at 必须是有限数值", "expires_at")
        if expiry <= now or expiry > now + MAX_TTL_SECONDS:
            raise FeedbackValidationError(Code.OUT_OF_RANGE,
                                          "expires_at 必须落在当前时间之后且不超过 30 天",
                                          "expires_at")
        return expiry, expiry - now

    return now + DEFAULT_WINDOW_TTL_SECONDS, DEFAULT_WINDOW_TTL_SECONDS


@dataclass(frozen=True, slots=True)
class ValidatedSubmission:
    kind: str
    match_key: str
    analyst_id: str
    reason: str
    request_id: str | None
    expires_at: float | None
    ttl_seconds: float | None


def parse_submission(request: Mapping[str, Any], now: float) -> ValidatedSubmission:
    """Validate an untrusted feedback request and derive its storage key."""

    kind = normalize_kind(request.get("kind"))
    analyst_id = clean_text(request.get("analyst_id"), "analyst_id",
                            max_length=MAX_ANALYST_LENGTH, coerce_number=True)

    reason_value = request.get("reason", request.get("note", ""))
    if reason_value is None or (isinstance(reason_value, str)
                                 and not reason_value.strip()):
        reason = ""
    else:
        reason = clean_text(reason_value, "reason", max_length=MAX_NOTE_LENGTH)

    request_id_value = request.get("request_id")
    request_id = None
    if request_id_value is not None:
        request_id = clean_text(request_id_value, "request_id",
                                max_length=MAX_REQUEST_ID_LENGTH,
                                pattern=_REQUEST_ID_RE)

    expires_at: float | None = None
    ttl_seconds: float | None = None

    if kind == Kind.SINGLE:
        alert_id = request.get("alert_id", request.get("alert"))
        fingerprint = request.get("fingerprint", request.get("fp",
                                                              request.get("alert_fingerprint")))
        if alert_id is not None and str(alert_id).strip():
            target = clean_text(alert_id, "alert_id", max_length=MAX_KEY_LENGTH,
                                pattern=_KEY_RE, coerce_number=True)
            match_key = single_alert_key(target)
        elif fingerprint is not None and str(fingerprint).strip():
            target = clean_text(fingerprint, "fingerprint", max_length=MAX_KEY_LENGTH,
                                pattern=_KEY_RE, coerce_number=True)
            match_key = single_fingerprint_key(target)
        else:
            raise FeedbackValidationError(
                Code.MISSING_TARGET,
                "single 抑制必须提供 alert_id 或 fingerprint", "alert_id")

    elif kind == Kind.RULE:
        rule_id = request.get("rule_id", request.get("ruleid", request.get("rule")))
        if rule_id is None or (isinstance(rule_id, str) and not rule_id.strip()):
            raise FeedbackValidationError(Code.MISSING_TARGET,
                                          "rule 抑制必须提供 rule_id", "rule_id")
        target = clean_text(rule_id, "rule_id", max_length=MAX_RULE_ID_LENGTH,
                            pattern=_RULE_ID_RE, coerce_number=True)
        match_key = rule_key(target)

    else:  # Kind.WINDOW
        signature = request.get("signature", request.get("match_key",
                                                         request.get("window_key",
                                                                     request.get("fingerprint"))))
        if signature is None or (isinstance(signature, str) and not signature.strip()):
            raise FeedbackValidationError(
                Code.MISSING_TARGET,
                "window 抑制必须提供 signature（同类告警签名）", "signature")
        target = clean_text(signature, "signature", max_length=MAX_KEY_LENGTH,
                            pattern=_KEY_RE, coerce_number=True)
        match_key = window_key(target)
        expires_at, ttl_seconds = resolve_window_ttl(request, now)

    return ValidatedSubmission(
        kind=kind,
        match_key=match_key,
        analyst_id=analyst_id,
        reason=reason,
        request_id=request_id,
        expires_at=expires_at,
        ttl_seconds=ttl_seconds,
    )


def canonical_json(value: Any) -> str:
    """Deterministic JSON encoding used for fingerprints and HMAC payloads."""

    return json_dumps(value)


def json_dumps(value: Any) -> str:
    import json
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, default=str)


def compute_alert_fingerprint(alert: Mapping[str, Any]) -> str:
    """Stable content fingerprint for a recurring alert class.

    Volatile fields (alert ``id`` and ingestion timestamp) are excluded so
    repeated occurrences of the same false-positive class hash together.
    """

    rule = alert.get("rule")
    rule_id = rule.get("id") if isinstance(rule, Mapping) else rule
    if rule_id is None:
        rule_id = alert.get("rule_id", "")

    agent = alert.get("agent")
    agent_id = agent.get("id") if isinstance(agent, Mapping) else agent
    if agent_id is None:
        agent_id = alert.get("agent_id", "")

    log = alert.get("full_log")
    if log is None:
        data = alert.get("data")
        log = canonical_json(data) if data is not None else ""

    identity = {
        "rule": str(rule_id or ""),
        "agent": str(agent_id or ""),
        "location": str(alert.get("location", "") or ""),
        "log": str(log or ""),
    }
    return hashlib.sha256(canonical_json(identity).encode("utf-8")).hexdigest()


def _fragment(value: Any) -> str:
    if value is None:
        return ""
    text = str(value)
    text = _CONTROL_CHARS_RE.sub("", text).strip()
    return text[:MAX_KEY_LENGTH]


def alert_candidate_keys(alert: Any) -> list[str]:
    """All suppression keys an alert may match, in evaluation priority order."""

    if not isinstance(alert, Mapping):
        return []

    keys: list[str] = []
    alert_id = alert.get("id", alert.get("alert_id"))
    alert_id_text = _fragment(alert_id)
    if alert_id_text:
        keys.append(single_alert_key(alert_id_text))

    explicit_fp = alert.get("fingerprint", alert.get("fp", alert.get("alert_fingerprint")))
    fingerprint = _fragment(explicit_fp) if explicit_fp is not None else compute_alert_fingerprint(alert)
    if fingerprint:
        keys.append(single_fingerprint_key(fingerprint))

    rule = alert.get("rule")
    rule_id = rule.get("id") if isinstance(rule, Mapping) else rule
    if rule_id is None:
        rule_id = alert.get("rule_id")
    rule_text = _fragment(rule_id)
    if rule_text:
        keys.append(rule_key(rule_text))

    signature = alert.get("signature", alert.get("window_signature",
                                                  alert.get("match_key",
                                                            alert.get("window_key"))))
    signature_text = _fragment(signature) if signature is not None else fingerprint
    if signature_text:
        keys.append(window_key(signature_text))

    return keys


class HmacAuthenticator:
    """Optional request authenticity check using a shared secret.

    The Wazuh API already authenticates analysts (RBAC); this helper is for
    deployments where feedback reaches the component through an untrusted
    boundary (message queue, webhook, CLI bridge). The token is
    ``HMAC-SHA256(secret, canonical(request without auth_token))``.
    """

    def __init__(self, secret: str | bytes):
        if isinstance(secret, str):
            secret = secret.encode("utf-8")
        if not secret:
            raise ValueError("HmacAuthenticator secret 不能为空")
        self._secret = secret

    def sign(self, request: Mapping[str, Any]) -> str:
        payload = {key: value for key, value in request.items() if key != "auth_token"}
        return hmac.new(self._secret, canonical_json(payload).encode("utf-8"),
                        hashlib.sha256).hexdigest()

    def __call__(self, request: Mapping[str, Any]) -> bool:
        token = request.get("auth_token")
        if not isinstance(token, str) or not token:
            return False
        expected = self.sign(request)
        return hmac.compare_digest(token, expected)


Authenticator = Callable[[Mapping[str, Any]], bool]
