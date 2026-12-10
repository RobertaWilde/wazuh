"""False-positive feedback closed-loop component for the Wazuh alert flow.

Typical in-process use from the alert pipeline or the analyst API::

    from wazuh.alertfeedback import AlertFeedbackGate, AlertFeedbackPipeline

    gate = AlertFeedbackGate(max_entries=10_000)
    pipeline = AlertFeedbackPipeline(gate)

    # Analyst confirms a false positive (single / rule / time window).
    gate.submit({"analyst_id": "alice", "kind": "rule", "rule_id": "5710"})

    # Every alert going through the pipeline is evaluated with one O(1) lookup.
    envelope = pipeline.handle_alert(wazuh_alert_json)
    if envelope["action"] == "suppress":
        continue  # do not index / notify

    # Undo the feedback; duplicate revocations are idempotent.
    gate.revoke(suppression_id)

The package only depends on the Python standard library and is thread-safe.
"""

from __future__ import annotations

from .gate import (
    AlertFeedbackGate,
    Decision,
    RevokeResult,
    SubmissionResult,
)
from .model import (
    ABSOLUTE_MAX_ENTRIES,
    DEFAULT_MAX_ENTRIES,
    Code,
    HmacAuthenticator,
    Kind,
    alert_candidate_keys,
    compute_alert_fingerprint,
)
from .pipeline import AlertFeedbackPipeline, main as cli_main
from .table import SuppressionTable

__version__ = "1.0.0"

__all__ = [
    "AlertFeedbackGate",
    "AlertFeedbackPipeline",
    "Decision",
    "RevokeResult",
    "SubmissionResult",
    "SuppressionTable",
    "HmacAuthenticator",
    "Kind",
    "Code",
    "ABSOLUTE_MAX_ENTRIES",
    "DEFAULT_MAX_ENTRIES",
    "alert_candidate_keys",
    "compute_alert_fingerprint",
    "cli_main",
    "__version__",
]
