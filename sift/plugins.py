"""
Plugin loader — extend sift without touching core.

A plugin is one .py file dropped into the plugins/ directory (or the
directory named by SIFT_PLUGINS_DIR). At startup sift imports each file and
calls its register(sift) function with a small registry:

    def register(sift):
        sift.add_signal(my_check)                     # a scoring signal
        sift.add_normalizer("/webhook/acme", my_fn)   # a new ingest source
        sift.add_action(my_action)                    # runs on every ESCALATE

The three interfaces are the same contracts core uses, so a plugin is
promoted to core (or core demoted to a plugin) by moving a function:

  signal(alert, ctx) -> {"label": str, "points": int, "detail": str} | None
      Identical to every built-in check in sift/core/checks.py. Return None
      to stay silent. ctx carries the pre-gathered lookups (see scorer.py).

  normalizer(raw) -> flat alert dict | None
      Identical to sift/core/normalize.py. The route must start with
      "/webhook/" and may not shadow a built-in source.

  action(alert_id, alert, score, receipt) -> None
      Called for every ESCALATE verdict, after the built-in notifications.
      Runs on the ingest thread — spawn a daemon thread for slow I/O, the
      way notify.py does.

A plugin that fails to import or register is reported and skipped; it can
never take the server down. Plugins may import third-party packages — the
zero-dependency promise applies to sift's core, and each plugin owns its own
requirements.

SECURITY: a plugin is arbitrary Python running with sift's privileges.
Only install plugins you have read and trust.
"""

import importlib.util
import os
import sys

import config

# Populated by load_plugins(). Signals run inside every alert's scoring pass;
# actions run on every ESCALATE; normalizer routes are injected into the
# webhook route table.
SIGNALS = []
ACTIONS = []
LOADED = []   # plugin file names that registered successfully
FAILED = []   # (file name, error string)

_pending_normalizers = {}
_injected_routes = set()


class _Registry:
    """The `sift` object handed to each plugin's register() function."""

    def __init__(self, plugin_name):
        self._name = plugin_name

    def add_signal(self, fn):
        if not callable(fn):
            raise TypeError(f"add_signal expects a callable, got {fn!r}")
        SIGNALS.append(fn)

    def add_normalizer(self, route, fn):
        from .handlers.webhooks import WEBHOOK_NORMALIZERS
        if not route.startswith("/webhook/"):
            raise ValueError(f"normalizer route must start with /webhook/, got {route!r}")
        if not callable(fn):
            raise TypeError(f"add_normalizer expects a callable, got {fn!r}")
        if route in WEBHOOK_NORMALIZERS or route in _pending_normalizers:
            raise ValueError(f"route {route!r} is already taken")
        _pending_normalizers[route] = fn

    def add_action(self, fn):
        if not callable(fn):
            raise TypeError(f"add_action expects a callable, got {fn!r}")
        ACTIONS.append(fn)


def _reset():
    """Forget everything a previous load registered (reload semantics)."""
    from .handlers.webhooks import WEBHOOK_NORMALIZERS
    SIGNALS.clear()
    ACTIONS.clear()
    LOADED.clear()
    FAILED.clear()
    _pending_normalizers.clear()
    for route in _injected_routes:
        WEBHOOK_NORMALIZERS.pop(route, None)
    _injected_routes.clear()


def load_plugins(directory=None):
    """
    Import every *.py in the plugins directory and call its register(sift).
    Idempotent: a second call reloads from scratch. Never raises.
    """
    from .handlers.webhooks import WEBHOOK_NORMALIZERS

    _reset()
    if not getattr(config, "ENABLE_PLUGINS", True):
        return
    directory = directory or getattr(config, "PLUGINS_DIR", "plugins")
    if not os.path.isdir(directory):
        return

    for fname in sorted(os.listdir(directory)):
        if not fname.endswith(".py") or fname.startswith("_"):
            continue
        path = os.path.join(directory, fname)
        module_name = "sift_plugin_" + fname[:-3]
        # Snapshot so a plugin that half-registers before failing leaves nothing behind.
        n_signals, n_actions = len(SIGNALS), len(ACTIONS)
        pending_before = set(_pending_normalizers)
        try:
            spec = importlib.util.spec_from_file_location(module_name, path)
            module = importlib.util.module_from_spec(spec)
            sys.modules[module_name] = module
            spec.loader.exec_module(module)
            register = getattr(module, "register", None)
            if not callable(register):
                raise AttributeError("plugin defines no register(sift) function")
            register(_Registry(fname))
            LOADED.append(fname)
        except Exception as exc:
            del SIGNALS[n_signals:]
            del ACTIONS[n_actions:]
            for route in set(_pending_normalizers) - pending_before:
                del _pending_normalizers[route]
            sys.modules.pop(module_name, None)
            FAILED.append((fname, f"{type(exc).__name__}: {exc}"))
            print(f"  [plugins] skipped {fname}: {exc!r}", file=sys.stderr)

    for route, fn in _pending_normalizers.items():
        WEBHOOK_NORMALIZERS[route] = fn
        _injected_routes.add(route)


def run_actions(alert_id, alert, score, receipt):
    """Fire every plugin action; one failing action never stops the rest."""
    for fn in ACTIONS:
        try:
            fn(alert_id, alert, score, receipt)
        except Exception as exc:
            print(f"  [plugins] action {getattr(fn, '__name__', fn)!r} failed: {exc!r}",
                  file=sys.stderr)
