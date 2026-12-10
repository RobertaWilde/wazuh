"""Thread-safe suppression table with a hard occupancy cap.

All state lives behind one re-entrant lock. The table keeps three indexes in
sync atomically:

* ``_entries``   -- suppression id -> entry (the occupancy counted by the cap)
* ``_key_index``  -- match key (namespaced ``kind:target``) -> suppression id
* ``_request_index`` -- client request id -> suppression id (idempotent retries)

Rejections and lifecycle events are bounded rings so observability never turns
into unbounded memory growth.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict, deque
from itertools import count
from typing import Any, Callable, Mapping

from .model import (
    ABSOLUTE_MAX_ENTRIES,
    DEFAULT_MAX_ENTRIES,
    DEFAULT_MAX_REQUEST_RECORDS,
    MAX_AUDIT_EVENTS,
    MAX_REJECTION_RECORDS,
)


class SuppressionEntry:
    """One active suppression rule."""

    __slots__ = ("id", "kind", "match_key", "analyst_id", "reason",
                 "request_id", "created_at", "expires_at", "ttl_seconds",
                 "hits", "last_used")

    def __init__(self, *, suppression_id: str, kind: str, match_key: str,
                 analyst_id: str, reason: str, request_id: str | None,
                 created_at: float, expires_at: float | None,
                 ttl_seconds: float | None):
        self.id = suppression_id
        self.kind = kind
        self.match_key = match_key
        self.analyst_id = analyst_id
        self.reason = reason
        self.request_id = request_id
        self.created_at = created_at
        self.expires_at = expires_at
        self.ttl_seconds = ttl_seconds
        self.hits = 0
        self.last_used = created_at

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "match_key": self.match_key,
            "analyst_id": self.analyst_id,
            "reason": self.reason,
            "request_id": self.request_id,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "ttl_seconds": self.ttl_seconds,
            "hits": self.hits,
        }


class RejectionRecord:
    __slots__ = ("seq", "at", "code", "message", "analyst_id", "kind",
                 "request_id", "summary")

    def __init__(self, seq: int, at: float, code: str, message: str,
                 analyst_id: str | None, kind: str | None,
                 request_id: str | None, summary: Mapping[str, Any]):
        self.seq = seq
        self.at = at
        self.code = code
        self.message = message
        self.analyst_id = analyst_id
        self.kind = kind
        self.request_id = request_id
        self.summary = dict(summary)

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "at": self.at,
            "code": self.code,
            "message": self.message,
            "analyst_id": self.analyst_id,
            "kind": self.kind,
            "request_id": self.request_id,
            "summary": self.summary,
        }


class SuppressionTable:
    """Hard-capped, concurrency-safe store of active suppressions."""

    POLICY_LRU = "lru"
    POLICY_REJECT = "reject"
    POLICIES = (POLICY_LRU, POLICY_REJECT)

    def __init__(self, max_entries: int = DEFAULT_MAX_ENTRIES,
                 eviction_policy: str = POLICY_LRU,
                 max_request_records: int = DEFAULT_MAX_REQUEST_RECORDS,
                 clock: Callable[[], float] = time.time):
        if isinstance(max_entries, bool) or not isinstance(max_entries, int):
            raise ValueError("max_entries 必须是整数")
        if max_entries < 1:
            raise ValueError("max_entries 必须 >= 1")
        self.max_entries = min(max_entries, ABSOLUTE_MAX_ENTRIES)
        if eviction_policy not in self.POLICIES:
            raise ValueError(f"未知淘汰策略 {eviction_policy!r}")
        self.eviction_policy = eviction_policy
        self.max_request_records = max(1, int(max_request_records))
        self._clock = clock
        self._lock = threading.RLock()
        self._entries: dict[str, SuppressionEntry] = {}
        self._key_index: dict[str, str] = {}
        self._request_index: "OrderedDict[str, str]" = OrderedDict()
        self._rejections: deque[RejectionRecord] = deque(maxlen=MAX_REJECTION_RECORDS)
        self._events: deque[dict[str, Any]] = deque(maxlen=MAX_AUDIT_EVENTS)
        self._seq = count(1)
        self.counters: dict[str, int] = {
            "submit_calls": 0,
            "accepted": 0,
            "rejected_total": 0,
            "revoke_calls": 0,
            "revoked": 0,
            "revoke_missing": 0,
            "decisions": 0,
            "suppressed": 0,
            "passed": 0,
            "evicted": 0,
            "superseded": 0,
            "expired_reclaimed": 0,
            "decision_errors": 0,
        }

    # ------------------------------------------------------------------ counters
    def bump(self, name: str, amount: int = 1) -> None:
        with self._lock:
            self.counters[name] = self.counters.get(name, 0) + amount

    # ------------------------------------------------------------------ audit
    def record_rejection(self, code: str, message: str, *,
                         analyst_id: str | None = None, kind: str | None = None,
                         request_id: str | None = None,
                         summary: Mapping[str, Any] | None = None) -> RejectionRecord:
        record = RejectionRecord(next(self._seq), self._clock(), code, message,
                                analyst_id, kind, request_id, summary or {})
        with self._lock:
            self._rejections.append(record)
            self.counters["rejected_total"] += 1
            self.counters[f"rejected:{code}"] = self.counters.get(f"rejected:{code}", 0) + 1
            self._events.append({"seq": record.seq, "at": record.at,
                                 "type": "rejected", "code": code,
                                 "analyst_id": analyst_id, "kind": kind})
        return record

    def record_event(self, event_type: str, **fields: Any) -> dict[str, Any]:
        event = {"seq": next(self._seq), "at": self._clock(), "type": event_type,
                 **fields}
        with self._lock:
            self._events.append(event)
        return event

    def recent_rejections(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._rejections)
        return [record.to_dict() for record in items[-max(0, limit):]]

    def recent_events(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._events)
        return items[-max(0, limit):]

    # ------------------------------------------------------------------ mutations
    def find_by_request_id(self, request_id: str) -> SuppressionEntry | None:
        with self._lock:
            suppression_id = self._request_index.get(request_id)
            if suppression_id is None:
                return None
            return self._entries.get(suppression_id)

    def add(self, entry: SuppressionEntry) -> SuppressionEntry | None:
        """Insert an entry, enforcing the cap atomically.

        Returns the stored entry, or ``None`` when the cap is full and the
        policy is ``reject``.
        """
        with self._lock:
            existing = self._entries.get(entry.id)
            if existing is not None:
                # Concurrent identical idempotent submission: keep the first
                # record; the payload is deterministic for a given request id.
                return existing

            self._reclaim_expired_locked()

            old_id = self._key_index.get(entry.match_key)
            if old_id is not None and old_id != entry.id:
                self._discard_locked(old_id)
                self.counters["superseded"] += 1

            if len(self._entries) >= self.max_entries:
                if self.eviction_policy == self.POLICY_REJECT:
                    return None
                self._evict_lru_locked()
                self.counters["evicted"] += 1

            self._entries[entry.id] = entry
            self._key_index[entry.match_key] = entry.id
            if entry.request_id:
                self._request_index[entry.request_id] = entry.id
                self._request_index.move_to_end(entry.request_id)
                while len(self._request_index) > self.max_request_records:
                    self._request_index.popitem(last=False)
            return entry

    def remove(self, suppression_id: str) -> SuppressionEntry | None:
        with self._lock:
            entry = self._entries.get(suppression_id)
            if entry is None:
                return None
            self._discard_locked(suppression_id)
            return entry

    def remove_by_key(self, kind: str, match_key: str) -> SuppressionEntry | None:
        with self._lock:
            suppression_id = self._key_index.get(match_key)
            if suppression_id is None:
                return None
            entry = self._entries.get(suppression_id)
            if entry is None:
                self._key_index.pop(match_key, None)
                return None
            if entry.kind != kind:
                return None
            self._discard_locked(suppression_id)
            return entry

    def match(self, candidate_keys: list[str], now: float) -> SuppressionEntry | None:
        """Return the first active entry matching any candidate key."""
        with self._lock:
            for key in candidate_keys:
                suppression_id = self._key_index.get(key)
                if suppression_id is None:
                    continue
                entry = self._entries.get(suppression_id)
                if entry is None:
                    self._key_index.pop(key, None)
                    continue
                if entry.expires_at is not None and entry.expires_at <= now:
                    self._discard_locked(suppression_id)
                    self.counters["expired_reclaimed"] += 1
                    continue
                entry.hits += 1
                entry.last_used = now
                return entry
            return None

    def reclaim_expired(self, now: float | None = None) -> int:
        with self._lock:
            return self._reclaim_expired_locked(now)

    # ------------------------------------------------------------------ inspection
    def size(self, *, reclaim: bool = True) -> int:
        with self._lock:
            if reclaim:
                self._reclaim_expired_locked()
            return len(self._entries)

    def get(self, suppression_id: str) -> SuppressionEntry | None:
        with self._lock:
            return self._entries.get(suppression_id)

    def entries_snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            return [entry.to_dict() for entry in self._entries.values()]

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            self._reclaim_expired_locked()
            by_kind: dict[str, int] = {}
            for entry in self._entries.values():
                by_kind[entry.kind] = by_kind.get(entry.kind, 0) + 1
            return {
                "table_size": len(self._entries),
                "max_entries": self.max_entries,
                "eviction_policy": self.eviction_policy,
                "active_by_kind": by_kind,
                "counters": dict(self.counters),
                "rejections_buffered": len(self._rejections),
                "events_buffered": len(self._events),
            }

    def debug_invariants(self) -> None:
        """Raise ``AssertionError`` if indexes and entries diverge."""
        with self._lock:
            assert len(self._entries) <= self.max_entries, "occupancy exceeds hard cap"
            for key, suppression_id in self._key_index.items():
                entry = self._entries.get(suppression_id)
                assert entry is not None, f"index {key} points to missing {suppression_id}"
                assert entry.match_key == key, f"index key mismatch for {suppression_id}"
            for suppression_id, entry in self._entries.items():
                assert self._key_index.get(entry.match_key) == suppression_id, (
                    f"entry {suppression_id} missing from key index")
            for request_id, suppression_id in self._request_index.items():
                assert suppression_id in self._entries, (
                    f"request index {request_id} points to missing {suppression_id}")

    # ------------------------------------------------------------------ internals
    def _discard_locked(self, suppression_id: str) -> None:
        entry = self._entries.pop(suppression_id, None)
        if entry is None:
            return
        if self._key_index.get(entry.match_key) == suppression_id:
            self._key_index.pop(entry.match_key, None)
        if entry.request_id and self._request_index.get(entry.request_id) == suppression_id:
            self._request_index.pop(entry.request_id, None)

    def _reclaim_expired_locked(self, now: float | None = None) -> int:
        current = self._clock() if now is None else now
        expired = [sid for sid, entry in self._entries.items()
                   if entry.expires_at is not None and entry.expires_at <= current]
        for suppression_id in expired:
            self._discard_locked(suppression_id)
        if expired:
            self.counters["expired_reclaimed"] += len(expired)
        return len(expired)

    def _evict_lru_locked(self) -> None:
        # Evict the least recently used entry; ``last_used`` is refreshed on
        # every decision hit and initialized at creation.
        victim_id = min(self._entries,
                        key=lambda sid: (self._entries[sid].last_used,
                                          self._entries[sid].created_at))
        self._discard_locked(victim_id)
