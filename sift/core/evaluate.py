"""
Detection-effectiveness evaluation — sift's proof of value, in numbers.

Feed it a labeled dataset (JSON lines, one alert per line):

    {"raw": {...the alert as the source would send it...}, "label": "malicious"}
    {"raw": {...}, "label": "benign"}

Each alert is normalized with the same auto-detection `cli.py send` uses,
scored by the real engine against a scratch database, then inserted — so the
stream-aware signals (duplicate flood, velocity, rule drift) see the same
history a live sift would have seen at that point in the file. Analyst
feedback is never simulated: that would be training on the test set.

Verdicts are compared against labels at sift's two natural operating points:

    strict   flagged = ESCALATE            "what demands attention right now"
    triage   flagged = ESCALATE or REVIEW  "what a human will eventually see"

The one number that matters most for an auto-closing tool is reported
separately: malicious alerts that landed in JUNK — the silent misses.
"""

_MALICIOUS = {"malicious", "attack", "true_positive", "bad"}
_BENIGN = {"benign", "noise", "false_positive", "good"}


def _confusion(results, flagged_verdicts):
    tp = fp = fn = tn = 0
    for r in results:
        flagged = r["verdict"] in flagged_verdicts
        if r["malicious"]:
            tp, fn = (tp + 1, fn) if flagged else (tp, fn + 1)
        else:
            fp, tn = (fp + 1, tn) if flagged else (fp, tn + 1)
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    f1 = (2 * precision * recall / (precision + recall)
          if precision not in (None, 0) and recall not in (None, 0) else None)
    return {
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": precision, "recall": recall, "f1": f1,
    }


def evaluate(rows, normalize, score_fn, insert_fn):
    """
    rows: iterable of {"raw": dict, "label": str} dicts.
    normalize(raw) -> alert dict | None (source auto-detection included).
    score_fn(alert) -> (score, verdict, receipt); insert_fn(alert, score,
    verdict, receipt) persists it so later alerts see realistic history.

    Returns the full report dict; raises ValueError on an unusable row so a
    typo in a dataset is loud, not silently skipped.
    """
    results = []
    skipped = 0
    for i, row in enumerate(rows, start=1):
        label = str(row.get("label", "")).lower().strip()
        if label in _MALICIOUS:
            malicious = True
        elif label in _BENIGN:
            malicious = False
        else:
            raise ValueError(
                f"line {i}: label {row.get('label')!r} is not one of "
                f"{sorted(_MALICIOUS)} / {sorted(_BENIGN)}"
            )
        raw = row.get("raw")
        if not isinstance(raw, dict):
            raise ValueError(f"line {i}: 'raw' must be a JSON object")

        try:
            alert = normalize(raw)
        except Exception:
            alert = None
        if alert is None:
            skipped += 1
            continue

        score, verdict, receipt = score_fn(alert)
        insert_fn(alert, score, verdict, receipt)
        results.append({
            "line": i,
            "source": alert.get("source"),
            "rule_id": alert.get("rule_id"),
            "rule_desc": alert.get("rule_desc"),
            "malicious": malicious,
            "score": score,
            "verdict": verdict,
        })

    missed = [r for r in results if r["malicious"] and r["verdict"] == "JUNK"]
    noisy = [r for r in results if not r["malicious"] and r["verdict"] == "ESCALATE"]
    return {
        "total": len(results),
        "skipped": skipped,
        "malicious": sum(1 for r in results if r["malicious"]),
        "benign": sum(1 for r in results if not r["malicious"]),
        "strict": _confusion(results, {"ESCALATE"}),
        "triage": _confusion(results, {"ESCALATE", "REVIEW"}),
        "missed_in_junk": missed,
        "benign_escalated": noisy,
        "results": results,
    }


def _pct(v):
    return f"{v:.1%}" if v is not None else "n/a"


def format_report(report):
    """The human-readable report `cli.py eval` prints."""
    lines = [
        "",
        f"  evaluated : {report['total']} alerts "
        f"({report['malicious']} malicious, {report['benign']} benign"
        + (f", {report['skipped']} skipped — no normalizer matched" if report["skipped"] else "")
        + ")",
        "",
        "  operating point        precision   recall      f1",
    ]
    for key, label in (("strict", "ESCALATE only"), ("triage", "ESCALATE + REVIEW")):
        c = report[key]
        lines.append(
            f"  {label:<21}  {_pct(c['precision']):>9}  {_pct(c['recall']):>7}  {_pct(c['f1']):>6}"
            f"    (tp {c['tp']}  fp {c['fp']}  fn {c['fn']}  tn {c['tn']})"
        )
    lines.append("")
    if report["missed_in_junk"]:
        lines.append(f"  SILENT MISSES — malicious alerts auto-closed as JUNK: {len(report['missed_in_junk'])}")
        for r in report["missed_in_junk"]:
            lines.append(
                f"    line {r['line']}: [{r['source']}] {r['rule_id']} — "
                f"{r['rule_desc'] or '?'} (score {r['score']})"
            )
    else:
        lines.append("  silent misses (malicious auto-closed as JUNK): none")
    if report["benign_escalated"]:
        lines.append(f"  false escalations (benign scored ESCALATE): {len(report['benign_escalated'])}")
        for r in report["benign_escalated"]:
            lines.append(
                f"    line {r['line']}: [{r['source']}] {r['rule_id']} — "
                f"{r['rule_desc'] or '?'} (score {r['score']})"
            )
    lines.append("")
    return "\n".join(lines)
