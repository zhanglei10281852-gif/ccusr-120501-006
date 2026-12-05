#!/usr/bin/env python3
"""Convenience entry point for the full relayops joint rehearsal."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from relayops.drill import run_drill  # noqa: E402

if __name__ == "__main__":
    result = run_drill(echo=True)
    sys.exit(0 if result.ok else 1)
