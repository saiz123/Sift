"""
Small structured-logging helper — standard library only.

sift historically wrote diagnostics with bare ``print(..., file=sys.stderr)``.
This centralises them onto a single timestamped, levelled logger so operators
can filter by severity and tell components apart, without pulling in any
dependency. The server's user-facing startup banner stays on ``print`` — that's
console UX, not diagnostics.

Usage:
    from sift.log import get_logger
    log = get_logger("enrich")
    log.warning("AbuseIPDB lookup for %s failed: %r", ip, exc)

Level is controlled by ``SIFT_LOG_LEVEL`` (default INFO).
"""

import logging
import os
import sys

_ROOT = "sift"
_CONFIGURED = False


def _configure():
    global _CONFIGURED
    if _CONFIGURED:
        return
    logger = logging.getLogger(_ROOT)
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter(
            "%(asctime)s %(levelname)-7s %(name)s: %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%S",
        ))
        logger.addHandler(handler)
        # Own namespace, own handler — don't double-log via the root logger.
        logger.propagate = False
    level = os.environ.get("SIFT_LOG_LEVEL", "INFO").upper()
    logger.setLevel(getattr(logging, level, logging.INFO))
    _CONFIGURED = True


def get_logger(component):
    """Return the logger for a component, e.g. get_logger("enrich") ->
    a logger named "sift.enrich"."""
    _configure()
    return logging.getLogger(f"{_ROOT}.{component}")
