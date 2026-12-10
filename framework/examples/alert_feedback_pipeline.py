#!/usr/bin/env python3
"""Example: wire the false-positive feedback component into an alert stream.

Run with the system interpreter from the repository root (the path bootstrap
below makes ``wazuh.alertfeedback`` importable from a checkout) or with the
Wazuh embedded interpreter where the ``wazuh`` package is installed::

    python3 framework/examples/alert_feedback_pipeline.py

The example shows the complete closed loop: an analyst confirms a false
positive at rule granularity, the pipeline evaluates a stream of Wazuh-shaped
alerts, matching alerts are dropped, and the suppression is revoked at the
end so the rule reports again.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

FRAMEWORK_DIR = Path(__file__).resolve().parents[1]
if str(FRAMEWORK_DIR) not in sys.path:
    sys.path.insert(0, str(FRAMEWORK_DIR))

from wazuh.alertfeedback import AlertFeedbackGate, AlertFeedbackPipeline  # noqa: E402


def main() -> int:
    gate = AlertFeedbackGate(max_entries=10_000)
    pipeline = AlertFeedbackPipeline(gate)

    feedback = gate.submit({
        "analyst_id": "soc-analyst-01",
        "kind": "rule",
        "rule_id": "5710",
        "reason": "Known scanner false positive on the edge proxy, confirmed 3 times",
        "request_id": "ticket-FP-20261210-01",
    })
    print("feedback accepted:", feedback.accepted, feedback.suppression_id)

    alerts = [
        {
            "id": "1765300000.1001",
            "rule": {"id": "5710", "level": 5, "description": "Host-based brute force"},
            "agent": {"id": "001", "name": "edge-proxy"},
            "location": "/var/ossec/logs/active-responses.log",
            "full_log": "sshd[1234]: Failed password for root from 10.20.0.6 port 51000 ssh2",
        },
        {
            "id": "1765300001.1002",
            "rule": {"id": "5712", "level": 7, "description": "SSHD authentication success"},
            "agent": {"id": "001", "name": "edge-proxy"},
            "location": "/var/log/auth.log",
            "full_log": "sshd[1235]: Accepted publickey for ops from 10.20.0.1",
        },
        {
            "id": "1765300002.1003",
            "rule": {"id": "5710", "level": 5},
            "agent": {"id": "002", "name": "web-02"},
            "location": "/var/log/auth.log",
            "full_log": "sshd[1236]: Failed password for invalid user admin from 10.20.0.6",
        },
    ]

    for alert in alerts:
        envelope = pipeline.handle_alert(alert)
        print(json.dumps({
            "alert_id": alert["id"],
            "rule_id": alert["rule"]["id"],
            "action": envelope["action"],
            "reason": envelope["decision"]["reason"],
        }, ensure_ascii=False))

    print("pipeline counts:", json.dumps(pipeline.counts(), ensure_ascii=False))

    revoked = gate.revoke(feedback.suppression_id, analyst_id="soc-analyst-01")
    print("revoke:", revoked.status)
    follow_up = pipeline.handle_alert(alerts[0])
    print("after revoke action:", follow_up["action"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
