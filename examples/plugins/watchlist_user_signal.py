"""
Example signal plugin: score up alerts from users on a local watchlist.

Copy into plugins/ to activate, then edit WATCHLIST and POINTS. A signal has
the same contract as the built-in checks in sift/core/checks.py: return one
receipt line, or None to stay silent.
"""

WATCHLIST = {
    # "former-employee",
    # "contractor-x",
}

POINTS = 40


def check_watchlist_user(alert, ctx):
    user = (alert.get("src_user") or "").lower()
    if user and user in {u.lower() for u in WATCHLIST}:
        return {
            "label": "Watchlisted user",
            "points": POINTS,
            "detail": f"'{alert['src_user']}' is on the local watchlist",
        }
    return None


def register(sift):
    sift.add_signal(check_watchlist_user)
