#!/usr/bin/env bash
# One-command acceptance check for the alert-feedback closed loop.
# Runs the same commands the verification runbook uses, with bounded workloads
# so the whole script stays well under the per-step timeout used by the
# platform's script runner.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
PKG_DIR="${REPO_ROOT}/framework/wazuh/alertfeedback"
cd "${REPO_ROOT}"

echo "=== [1/4] unit + acceptance suite (27 tests) ==="
python3 "${PKG_DIR}/tests/test_alert_feedback.py"

echo "=== [2/4] performance gate (new decision path <= 1.05x baseline) ==="
python3 "${PKG_DIR}/benchmark.py" --check --quick

echo "=== [3/4] 100-analyst concurrency stress ==="
python3 "${PKG_DIR}/stress.py" --analysts 100 --operations 50 --rounds 1

echo "=== [4/4] four-path demo ==="
python3 "${PKG_DIR}/pipeline.py" demo >/dev/null
python3 "${REPO_ROOT}/framework/examples/alert_feedback_pipeline.py" >/dev/null

echo "ALL ALERT-FEEDBACK CHECKS PASSED"
