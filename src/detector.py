from datetime import timedelta
from typing import Any


def _in_window(earlier_dt, later_dt, window_seconds: int) -> bool:
    return (later_dt - earlier_dt) <= timedelta(seconds=window_seconds)


def detect_brute_force_failed_logins(
    events: list[dict[str, Any]], rule_cfg: dict[str, Any]
) -> list[dict[str, Any]]:
    """Rule 1: Detect multiple failed logins for the same user/IP within a time window."""
    if not rule_cfg.get("enabled", True):
        return []

    target_event = rule_cfg.get("event_type", "LOGIN_FAILED").upper()
    threshold = int(rule_cfg.get("threshold", 3))
    window_seconds = int(rule_cfg.get("window_seconds", 120))
    severity = rule_cfg.get("severity", "HIGH")

    failed_events = [e for e in events if e["event_type"] == target_event]
    alerts: list[dict[str, Any]] = []
    seen_groups: set[tuple[str, str, tuple[int, ...]]] = set()

    for i, start_ev in enumerate(failed_events):
        group = [start_ev]
        for later_ev in failed_events[i + 1 :]:
            if (
                later_ev["username"] == start_ev["username"]
                and later_ev["source_ip"] == start_ev["source_ip"]
                and _in_window(start_ev["dt_obj"], later_ev["dt_obj"], window_seconds)
            ):
                group.append(later_ev)

        if len(group) >= threshold:
            row_nums = tuple(ev["row_number"] for ev in group)
            key = (start_ev["username"], start_ev["source_ip"], row_nums)
            if key not in seen_groups:
                seen_groups.add(key)
                alerts.append(
                    {
                        "rule_name": "brute_force_failed_logins",
                        "severity": severity,
                        "username": start_ev["username"],
                        "source_ip": start_ev["source_ip"],
                        "timestamp": group[-1]["timestamp"],
                        "evidence_rows": list(row_nums),
                        "description": (
                            f"{len(group)} failed login attempts for user '{start_ev['username']}' "
                            f"from IP {start_ev['source_ip']} within {window_seconds}s"
                        ),
                    }
                )
    return alerts


def detect_success_after_failures(
    events: list[dict[str, Any]], rule_cfg: dict[str, Any]
) -> list[dict[str, Any]]:
    """Rule 2: Detect a successful login shortly after multiple failed login attempts."""
    if not rule_cfg.get("enabled", True):
        return []

    failed_threshold = int(rule_cfg.get("failed_threshold", 3))
    window_seconds = int(rule_cfg.get("window_seconds", 180))
    severity = rule_cfg.get("severity", "CRITICAL")
    alerts: list[dict[str, Any]] = []

    for idx, ev in enumerate(events):
        if ev["event_type"] != "LOGIN_SUCCESS":
            continue

        prior_failures = [
            prev
            for prev in events[:idx]
            if prev["event_type"] == "LOGIN_FAILED"
            and prev["username"] == ev["username"]
            and prev["source_ip"] == ev["source_ip"]
            and _in_window(prev["dt_obj"], ev["dt_obj"], window_seconds)
        ]

        if len(prior_failures) >= failed_threshold:
            evidence_rows = [f["row_number"] for f in prior_failures] + [ev["row_number"]]
            alerts.append(
                {
                    "rule_name": "success_after_failures",
                    "severity": severity,
                    "username": ev["username"],
                    "source_ip": ev["source_ip"],
                    "timestamp": ev["timestamp"],
                    "evidence_rows": evidence_rows,
                    "description": (
                        f"Successful login for '{ev['username']}' from {ev['source_ip']} "
                        f"after {len(prior_failures)} failed attempts within {window_seconds}s"
                    ),
                }
            )
    return alerts


def detect_privilege_change(
    events: list[dict[str, Any]], rule_cfg: dict[str, Any]
) -> list[dict[str, Any]]:
    """Rule 3: Detect privilege or role change events."""
    if not rule_cfg.get("enabled", True):
        return []

    watched_types = {t.upper() for t in rule_cfg.get("event_types", ["PRIVILEGE_CHANGE"])}
    severity = rule_cfg.get("severity", "MEDIUM")
    alerts: list[dict[str, Any]] = []

    for ev in events:
        if ev["event_type"] in watched_types:
            alerts.append(
                {
                    "rule_name": "privilege_change_alert",
                    "severity": severity,
                    "username": ev["username"],
                    "source_ip": ev["source_ip"],
                    "timestamp": ev["timestamp"],
                    "evidence_rows": [ev["row_number"]],
                    "description": (
                        f"Privilege/role change observed for '{ev['username']}' "
                        f"from IP {ev['source_ip']} ({ev['message']})"
                    ),
                }
            )
    return alerts


def detect_repeated_access_denied(
    events: list[dict[str, Any]], rule_cfg: dict[str, Any]
) -> list[dict[str, Any]]:
    """Rule 4: Detect access denied events within a configured window."""
    if not rule_cfg.get("enabled", True):
        return []

    target_event = rule_cfg.get("event_type", "ACCESS_DENIED").upper()
    threshold = int(rule_cfg.get("threshold", 1))
    window_seconds = int(rule_cfg.get("window_seconds", 300))
    severity = rule_cfg.get("severity", "MEDIUM")

    denied_events = [e for e in events if e["event_type"] == target_event]
    alerts: list[dict[str, Any]] = []
    seen_groups: set[tuple[str, str, tuple[int, ...]]] = set()

    for i, start_ev in enumerate(denied_events):
        group = [start_ev]
        for later_ev in denied_events[i + 1 :]:
            if (
                later_ev["username"] == start_ev["username"]
                and later_ev["source_ip"] == start_ev["source_ip"]
                and _in_window(start_ev["dt_obj"], later_ev["dt_obj"], window_seconds)
            ):
                group.append(later_ev)

        if len(group) >= threshold:
            row_nums = tuple(ev["row_number"] for ev in group)
            key = (start_ev["username"], start_ev["source_ip"], row_nums)
            if key not in seen_groups:
                seen_groups.add(key)
                alerts.append(
                    {
                        "rule_name": "repeated_access_denied",
                        "severity": severity,
                        "username": start_ev["username"],
                        "source_ip": start_ev["source_ip"],
                        "timestamp": group[-1]["timestamp"],
                        "evidence_rows": list(row_nums),
                        "description": (
                            f"{len(group)} access denied event(s) for '{start_ev['username']}' "
                            f"from IP {start_ev['source_ip']} within {window_seconds}s"
                        ),
                    }
                )
    return alerts


def run_detection_rules(
    events: list[dict[str, Any]], rules_config: dict[str, Any]
) -> list[dict[str, Any]]:
    """Run all enabled detection rules on normalized events and return alerts."""
    alerts: list[dict[str, Any]] = []
    alerts.extend(
        detect_brute_force_failed_logins(
            events, rules_config.get("brute_force_failed_logins", {})
        )
    )
    alerts.extend(
        detect_success_after_failures(
            events, rules_config.get("success_after_failures", {})
        )
    )
    alerts.extend(
        detect_privilege_change(
            events, rules_config.get("privilege_change_alert", {})
        )
    )
    alerts.extend(
        detect_repeated_access_denied(
            events, rules_config.get("repeated_access_denied", {})
        )
    )
    return alerts