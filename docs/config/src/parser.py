import csv
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


REQUIRED_COLUMNS = ["timestamp", "source", "event_type", "username", "source_ip", "message"]


def parse_timestamp(raw_ts: str) -> datetime | None:
    """Parse ISO-8601 timestamp strings (including trailing 'Z') into timezone-aware UTC datetime."""
    if not raw_ts or not raw_ts.strip():
        return None
    cleaned = raw_ts.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt
    except ValueError:
        return None


def normalize_row(row_number: int, raw_row: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
    """Validate and normalize a single CSV log row. Returns (normalized_event, reject_reason)."""
    for col in REQUIRED_COLUMNS:
        if col not in raw_row or raw_row[col] is None:
            return None, f"missing_column_{col}"

    if None in raw_row:
        return None, "extra_columns_malformed_row"

    ts_raw = str(raw_row["timestamp"]).strip()
    parsed_dt = parse_timestamp(ts_raw)
    if parsed_dt is None:
        return None, "invalid_timestamp"

    source = str(raw_row["source"]).strip()
    event_type = str(raw_row["event_type"]).strip().upper()
    username = str(raw_row["username"]).strip()
    source_ip = str(raw_row["source_ip"]).strip()
    message = str(raw_row["message"]).strip()

    if not source:
        return None, "missing_source"
    if not event_type:
        return None, "missing_event_type"
    if not username:
        return None, "missing_username"
    if not source_ip:
        return None, "missing_source_ip"

    event = {
        "row_number": row_number,
        "timestamp": parsed_dt.isoformat(),
        "dt_obj": parsed_dt,
        "source": source,
        "event_type": event_type,
        "username": username,
        "source_ip": source_ip,
        "message": message,
    }
    return event, None


def parse_csv_logs(csv_path: str | Path) -> dict[str, Any]:
    """Read a CSV log file safely and return valid normalized events plus rejection stats."""
    path = Path(csv_path)
    valid_events: list[dict[str, Any]] = []
    rejected_rows: list[dict[str, Any]] = []
    reason_counts: dict[str, int] = {}

    if not path.exists():
        raise FileNotFoundError(f"Log file not found: {path}")

    with path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        if reader.fieldnames != REQUIRED_COLUMNS:
            raise ValueError(
                f"Invalid CSV header {reader.fieldnames}. Expected {REQUIRED_COLUMNS}"
            )

        # Data rows start at line 2 because line 1 is the header
        for idx, raw_row in enumerate(reader, start=2):
            if not raw_row or all(
                (v is None or str(v).strip() == "") for v in raw_row.values()
            ):
                reason = "blank_line"
                reason_counts[reason] = reason_counts.get(reason, 0) + 1
                rejected_rows.append({"row_number": idx, "reason": reason, "raw": raw_row})
                continue

            event, reason = normalize_row(idx, raw_row)
            if event is not None:
                valid_events.append(event)
            else:
                reason_key = reason or "unknown_error"
                reason_counts[reason_key] = reason_counts.get(reason_key, 0) + 1
                rejected_rows.append({"row_number": idx, "reason": reason_key, "raw": raw_row})

    return {
        "valid_events": valid_events,
        "rejected_rows": rejected_rows,
        "total_valid": len(valid_events),
        "total_rejected": len(rejected_rows),
        "reason_counts": reason_counts,
    }


if __name__ == "__main__":
    result = parse_csv_logs("data/auth_logs.csv")
    print(f"Valid events: {result['total_valid']}")
    print(f"Rejected rows: {result['total_rejected']}")
    print(f"Rejection reasons: {result['reason_counts']}")