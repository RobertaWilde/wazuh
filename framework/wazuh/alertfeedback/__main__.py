"""``python3 -m wazuh.alertfeedback`` entry point."""

from .pipeline import main

if __name__ == "__main__":
    raise SystemExit(main())
