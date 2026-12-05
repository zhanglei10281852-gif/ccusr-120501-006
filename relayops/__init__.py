"""救援配送多端中继作业系统 (relayops).

Connects vehicle short-range relays, the station warehouse, field handheld
terminals and box devices around the supplied synthetic joint-debug
materials.  Entry points:

* ``python -m relayops drill`` -- run the full end-to-end joint rehearsal;
* ``python -m relayops verify`` -- verify fixtures and compat readers only;
* ``python run_drill.py`` -- same as ``drill`` from the repository root.
"""

__version__ = "1.0.0"

from .drill import DrillResult, run_drill  # noqa: E402

__all__ = ["__version__", "run_drill", "DrillResult"]
