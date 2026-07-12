# sift plugins

Drop a `.py` file in this directory and restart sift — that's the whole
install. Files starting with `_` are ignored. Set `SIFT_PLUGINS_DIR` to load
from somewhere else, or `ENABLE_PLUGINS = False` in `config.py` to turn
plugins off entirely.

> **Security:** a plugin is arbitrary Python running with sift's privileges.
> Only install plugins you have read and trust.

## Writing a plugin

A plugin exports one function, `register(sift)`, and uses the registry to add
any combination of the three extension points:

```python
def register(sift):
    sift.add_signal(check_my_thing)              # scoring signal
    sift.add_normalizer("/webhook/acme", parse)  # new ingest source
    sift.add_action(page_the_oncall)             # runs on every ESCALATE
```

The contracts are exactly the ones core uses — a plugin is promoted to core
by moving a function.

### Signal — `fn(alert, ctx) -> line | None`

Same contract as every built-in check in `sift/core/checks.py`. Look at the
alert (and `ctx`, the pre-gathered DB/enrichment context), then either return
`None` to stay silent or one receipt line:

```python
def check_watchlist_user(alert, ctx):
    if alert.get("src_user") in {"badactor", "contractor-x"}:
        return {"label": "Watchlisted user", "points": 40,
                "detail": f"'{alert['src_user']}' is on the local watchlist"}
    return None
```

Every point must come with a sentence a tired analyst can read at 3am —
that's the house rule.

### Normalizer — `fn(raw) -> alert | None`

Same contract as `sift/core/normalize.py`. Receives the posted JSON, returns
a flat dict with sift's standard keys (`rule_id`, `rule_desc`, `rule_level`
0–15, `src_ip`, `src_user`, `target`, `file_hash`, `timestamp`, `source`,
`raw`) — or `None` to skip the event. The route must start with `/webhook/`
and may not shadow a built-in source.

### Action — `fn(alert_id, alert, score, receipt) -> None`

Called for every ESCALATE verdict, after the built-in notifications. It runs
on the ingest thread — for anything that touches the network, spawn a daemon
thread with a short timeout, the way `notify.py` does.

## Rules of the road

- A plugin that fails to import or register is skipped with a warning at
  startup — it never takes sift down. Anything it half-registered is rolled
  back.
- Plugins may use third-party packages. sift's zero-dependency promise
  applies to core; each plugin owns its own requirements.
- Working examples live in `examples/plugins/` — copy one here to activate it.
