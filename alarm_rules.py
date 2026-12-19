"""Normalisasi dan matching AND dengan prioritas protect sebelum whitelist."""

from __future__ import annotations

from typing import Any, Optional

STATUS_UNDEFINED = "Undefined"
STATUS_FALSE_POSITIVE = "False Positive"
STATUS_EXCLUSION = "Exclusion"
DISPOSITIONS = {STATUS_FALSE_POSITIVE, STATUS_EXCLUSION}
HIGH_SEVERITIES = {"high", "critical"}


def _norm(value: Any) -> str:
    """Samakan dash dan whitespace yang tidak tampak berbeda di UI."""
    text = str(value or "")
    for dash in ("–", "—", "−"):
        text = text.replace(dash, "-")
    return " ".join(text.split()).strip().lower()


def _as_int(value: Any) -> Optional[int]:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _match_rule(alarm: dict[str, Any], rule: dict[str, Any]) -> bool:
    name = _norm(alarm.get("alarm_name"))
    atype = _norm(alarm.get("alarm_type"))
    agent = _norm(alarm.get("agent_name"))
    client = _norm(alarm.get("client"))
    severity = _norm(alarm.get("severity"))
    count = _as_int(alarm.get("alarm_count"))
    checks = {
        "alarm_name_equals": lambda v: name == _norm(v),
        "alarm_name_contains": lambda v: _norm(v) in name,
        "alarm_type_equals": lambda v: atype == _norm(v),
        "agent_name_equals": lambda v: agent == _norm(v),
        "client_equals": lambda v: client == _norm(v),
        "severity_equals": lambda v: severity == _norm(v),
        # Count yang hilang/rusak tidak boleh membuat rule match.
        "alarm_count_gte": lambda v: (
            count is not None
            and (threshold := _as_int(v)) is not None
            and count >= threshold
        ),
        "alarm_count_lte": lambda v: (
            count is not None
            and (threshold := _as_int(v)) is not None
            and count <= threshold
        ),
    }
    matched = False
    for field, check in checks.items():
        if field not in rule or str(rule[field]).strip() == "":
            continue
        if not check(rule[field]):
            return False
        matched = True
    return matched


def evaluate_alarm(alarm, whitelist, protect, protect_high_severity):
    if protect_high_severity and _norm(alarm.get("severity")) in HIGH_SEVERITIES:
        return (
            "skip",
            f"Protect: severity '{alarm.get('severity')}' (toggle high-severity ON)",
        )
    for rule in protect:
        if _match_rule(alarm, rule):
            return ("skip", f"Protect: {rule.get('reason', 'match protect_list')}")
    for rule in whitelist:
        if _match_rule(alarm, rule):
            action = (
                "exclude" if rule.get("disposition") == STATUS_EXCLUSION else "close"
            )
            return (action, rule.get("reason", "Known false positive"))
    return ("leave", "")
