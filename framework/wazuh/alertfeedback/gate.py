"""Public facade of the false-positive feedback closed loop.

``AlertFeedbackGate`` is the object the alert pipeline and the analyst
console call. It wires validation, the capped table, the optional request
authenticator and the observability rings together.

Contract for untrusted input: every public mutating/decision method converts
bad input into a structured result or decision instead of raising, so a
forged request can never crash the alert path. Rejections are counted, stored
in a bounded ring and emitted through the ``wazuh.alertfeedback`` logger.
"""

from __future__ import annotations

import logging
import time
import uuid
from dataclasses import dataclass
from typing import Any, Callable, Mapping

from .model import (
    Code,
    Authenticator,
    FeedbackValidationError,
    ValidatedSubmission,
    alert_candidate_keys,
    parse_submission,
)
from .table import RejectionRecord, SuppressionEntry, SuppressionTable

LOGGER = logging.getLogger("wazuh.alertfeedback")


_CONTROL_CHARS = "".join(chr(code) for code in range(0x20)) + chr(0x7F)
_CONTROL_TABLE = str.maketrans({char: "?" for char in _CONTROL_CHARS})


def sanitize_text(value: Any, limit: int = 256) -> str | None:
    """Strip control characters and cap length for audit/log fields."""

    if not isinstance(value, str):
        return None
    cleaned = value.translate(_CONTROL_TABLE).strip()
    return cleaned[:limit] or None


def _safe_summary(request: Any) -> dict[str, Any]:
    """Build a log/audit summary that never carries the auth token."""

    if not isinstance(request, Mapping):
        return {"input_type": type(request).__name__}
    summary: dict[str, Any] = {}
    for key, value in request.items():
        if key == "auth_token":
            summary[key] = "<redacted>"
            continue
        if isinstance(value, str):
            summary[key] = value.translate(_CONTROL_TABLE)[:128]
        elif isinstance(value, (int, float, bool)) or value is None:
            summary[key] = value
        else:
            summary[key] = f"<{type(value).__name__}>"
    return summary


@dataclass(slots=True)
class SubmissionResult:
    accepted: bool
    code: str
    message: str
    suppression_id: str | None = None
    duplicate: bool = False
    entry: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted": self.accepted,
            "code": self.code,
            "message": self.message,
            "suppression_id": self.suppression_id,
            "duplicate": self.duplicate,
            "entry": self.entry,
        }


@dataclass(slots=True)
class RevokeResult:
    status: str  # "revoked" | "not_found" | "invalid"
    code: str
    message: str
    suppression_id: str | None = None

    @property
    def revoked(self) -> bool:
        return self.status == "revoked"

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "code": self.code,
            "message": self.message,
            "suppression_id": self.suppression_id,
            "revoked": self.revoked,
        }


@dataclass(slots=True)
class Decision:
    suppressed: bool
    action: str  # "suppress" | "emit"
    reason: str
    suppression_id: str | None = None
    kind: str | None = None
    match_key: str | None = None
    expires_at: float | None = None

    @property
    def allowed(self) -> bool:
        return not self.suppressed

    @classmethod
    def emit(cls, reason: str) -> "Decision":
        return cls(suppressed=False, action="emit", reason=reason)

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "suppressed": self.suppressed,
            "reason": self.reason,
            "suppression_id": self.suppression_id,
            "kind": self.kind,
            "match_key": self.match_key,
            "expires_at": self.expires_at,
        }


class AlertFeedbackGate:
    """Thread-safe feedback-to-suppression gate."""

    def __init__(self, *, max_entries: int = 10_000,
                 eviction_policy: str = SuppressionTable.POLICY_LRU,
                 authenticator: Authenticator | None = None,
                 clock: Callable[[], float] | None = None,
                 audit_sink: Callable[[RejectionRecord], None] | None = None):
        self._clock = clock or time.time
        self.table = SuppressionTable(max_entries=max_entries,
                                      eviction_policy=eviction_policy,
                                      clock=self._clock)
        self._authenticator = authenticator
        self._audit_sink = audit_sink

    # ------------------------------------------------------------------ submit
    def submit(self, request: Mapping[str, Any] | Any) -> SubmissionResult:
        """Validate and apply one analyst feedback request.

        Never raises for malformed or forged input; the rejection is returned
        and observable through :meth:`recent_rejections` and the logger.
        """

        self.table.bump("submit_calls")
        try:
            return self._submit(request)
        except FeedbackValidationError as error:
            return self._reject(error.code, error.message, request,
                                analyst_id=_safe_text(request, "analyst_id"),
                                kind=_safe_text(request, "kind"),
                                request_id=_safe_text(request, "request_id"))
        except Exception as error:  # noqa: BLE001 - boundary must never crash
            LOGGER.exception("alertfeedback submit failed: %s", error)
            record = self.table.record_rejection(
                Code.INTERNAL_ERROR, f"组件内部拒绝：{type(error).__name__}",
                summary=_safe_summary(request))
            self._dispatch_sink(record)
            return SubmissionResult(False, Code.INTERNAL_ERROR,
                                   "请求被组件拒绝（内部错误已记录）")

    def _submit(self, request: Any) -> SubmissionResult:
        if not isinstance(request, Mapping):
            raise FeedbackValidationError(Code.INVALID_REQUEST,
                                          "反馈请求必须是 JSON 对象/映射")

        if self._authenticator is not None and not self._authenticator(request):
            return self._reject(Code.FORGED_CREDENTIAL,
                                "请求缺少有效认证令牌，判定为伪造请求并拒绝",
                                request, analyst_id=_safe_text(request, "analyst_id"),
                                kind=_safe_text(request, "kind"),
                                request_id=_safe_text(request, "request_id"))

        now = self._clock()
        validated: ValidatedSubmission = parse_submission(request, now)

        if validated.request_id is not None:
            prior = self.table.find_by_request_id(validated.request_id)
            if prior is not None:
                self.table.bump("accepted")
                self.table.record_event("submission_duplicate",
                                        suppression_id=prior.id,
                                        request_id=validated.request_id,
                                        analyst_id=validated.analyst_id)
                return SubmissionResult(True, Code.DUPLICATE,
                                        "相同 request_id 的提交已存在，返回原抑制",
                                        suppression_id=prior.id, duplicate=True,
                                        entry=prior.to_dict())
            suppression_id = self._deterministic_id(validated.request_id)
        else:
            suppression_id = "sup_" + uuid.uuid4().hex[:24]

        entry = SuppressionEntry(
            suppression_id=suppression_id,
            kind=validated.kind,
            match_key=validated.match_key,
            analyst_id=validated.analyst_id,
            reason=validated.reason,
            request_id=validated.request_id,
            created_at=now,
            expires_at=validated.expires_at,
            ttl_seconds=validated.ttl_seconds,
        )
        stored = self.table.add(entry)
        if stored is None:
            return self._reject(Code.TABLE_FULL,
                                f"抑制表已达硬上限 {self.table.max_entries}，"
                                "且淘汰策略为 reject",
                                request, analyst_id=validated.analyst_id,
                                kind=validated.kind,
                                request_id=validated.request_id)

        self.table.bump("accepted")
        self.table.record_event("submission_accepted",
                                suppression_id=stored.id, kind=stored.kind,
                                match_key=stored.match_key,
                                analyst_id=stored.analyst_id,
                                request_id=stored.request_id,
                                expires_at=stored.expires_at)
        LOGGER.info("alertfeedback accepted suppression id=%s kind=%s key=%s "
                    "analyst=%s", stored.id, stored.kind, stored.match_key,
                    stored.analyst_id)
        return SubmissionResult(True, Code.ACCEPTED, "抑制已生效",
                                suppression_id=stored.id, entry=stored.to_dict())

    # ------------------------------------------------------------------ revoke
    def revoke(self, suppression_id: str | None = None, *,
               kind: str | None = None, match_key: str | None = None,
               analyst_id: str = "system", reason: str = "") -> RevokeResult:
        """Revoke a suppression. Idempotent: repeated/unknown revocations return
        a structured ``not_found`` result instead of raising."""

        self.table.bump("revoke_calls")
        analyst_id = sanitize_text(analyst_id, 128) or "system"
        try:
            entry: SuppressionEntry | None = None
            target_id = suppression_id
            if suppression_id is not None:
                if not isinstance(suppression_id, str) or not suppression_id.strip():
                    return RevokeResult("invalid", Code.INVALID_FIELD,
                                        "suppression_id 必须是非空字符串")
                entry = self.table.remove(suppression_id.strip())
            elif kind is not None and match_key is not None:
                namespaced = match_key if ":" in match_key and match_key.split(":", 1)[0] == kind \
                    else _namespaced_key(kind, match_key)
                entry = self.table.remove_by_key(kind, namespaced)
                target_id = entry.id if entry else None
            else:
                return RevokeResult("invalid", Code.INVALID_REQUEST,
                                    "撤销必须提供 suppression_id 或 (kind, match_key)")

            if entry is None:
                self.table.bump("revoke_missing")
                self.table.record_event("revoke_missing",
                                        suppression_id=target_id, analyst_id=analyst_id)
                LOGGER.info("alertfeedback revoke missed id=%s analyst=%s",
                            target_id, analyst_id)
                return RevokeResult("not_found", Code.NOT_FOUND,
                                     "抑制不存在或已被撤销（重复撤销按幂等处理）",
                                     suppression_id=target_id)

            self.table.bump("revoked")
            self.table.record_event("revoked", suppression_id=entry.id,
                                    kind=entry.kind, match_key=entry.match_key,
                                    analyst_id=analyst_id, reason=reason)
            LOGGER.info("alertfeedback revoked suppression id=%s kind=%s "
                        "analyst=%s", entry.id, entry.kind, analyst_id)
            return RevokeResult("revoked", "revoked", "抑制已撤销，告警恢复正常判定",
                                suppression_id=entry.id)
        except Exception as error:  # noqa: BLE001 - boundary must never crash
            LOGGER.exception("alertfeedback revoke failed: %s", error)
            return RevokeResult("invalid", Code.INTERNAL_ERROR,
                                f"撤销请求被组件拒绝：{type(error).__name__}")

    # ------------------------------------------------------------------ decision
    def decide(self, alert: Mapping[str, Any] | Any) -> Decision:
        """Evaluate one alert against all active suppressions (hot path)."""

        self.table.bump("decisions")
        try:
            keys = alert_candidate_keys(alert)
            if not keys:
                self.table.bump("passed")
                return Decision.emit("告警缺少可匹配字段，按放行处理")
            now = self._clock()
            entry = self.table.match(keys, now)
            if entry is None:
                self.table.bump("passed")
                return Decision.emit("无命中的有效抑制")
            self.table.bump("suppressed")
            return Decision(
                suppressed=True,
                action="suppress",
                reason=f"命中{entry.kind}抑制 {entry.id}",
                suppression_id=entry.id,
                kind=entry.kind,
                match_key=entry.match_key,
                expires_at=entry.expires_at,
            )
        except Exception as error:  # noqa: BLE001 - fail open for monitoring
            self.table.bump("decision_errors")
            LOGGER.exception("alertfeedback decide failed, fail open: %s", error)
            return Decision.emit(f"判定异常，按放行处理：{type(error).__name__}")

    # ------------------------------------------------------------------ observability
    def stats(self) -> dict[str, Any]:
        return self.table.snapshot()

    def recent_rejections(self, limit: int = 50) -> list[dict[str, Any]]:
        return self.table.recent_rejections(limit)

    def recent_events(self, limit: int = 100) -> list[dict[str, Any]]:
        return self.table.recent_events(limit)

    def debug_invariants(self) -> None:
        self.table.debug_invariants()

    # ------------------------------------------------------------------ internals
    def _reject(self, code: str, message: str, request: Any, *,
                analyst_id: str | None = None, kind: str | None = None,
                request_id: str | None = None) -> SubmissionResult:
        safe_analyst = sanitize_text(analyst_id, 128)
        safe_kind = sanitize_text(kind, 64)
        safe_request_id = sanitize_text(request_id, 128)
        record = self.table.record_rejection(
            code, message,
            analyst_id=safe_analyst,
            kind=safe_kind,
            request_id=safe_request_id,
            summary=_safe_summary(request))
        self._dispatch_sink(record)
        LOGGER.warning("alertfeedback rejection code=%s message=%s analyst=%s",
                       code, message, safe_analyst)
        return SubmissionResult(False, code, message)

    def _dispatch_sink(self, record: RejectionRecord) -> None:
        if self._audit_sink is None:
            return
        try:
            self._audit_sink(record)
        except Exception as error:  # noqa: BLE001 - sink failure must not hurt
            LOGGER.warning("alertfeedback audit sink failed: %s", error)

    @staticmethod
    def _deterministic_id(request_id: str) -> str:
        import hashlib
        digest = hashlib.sha256(f"request:{request_id}".encode("utf-8")).hexdigest()[:24]
        return f"sup_{digest}"


def _safe_text(request: Any, key: str) -> str | None:
    if not isinstance(request, Mapping):
        return None
    value = request.get(key)
    return value if isinstance(value, str) else None


def _namespaced_key(kind: str, target: str) -> str:
    if kind == "single":
        return f"single:alert:{target}"
    if kind == "rule":
        return f"rule:{target}"
    return f"window:sig:{target}"
