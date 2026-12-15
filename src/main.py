import json
from pathlib import Path

from src.detector import run_detection_rules
from src.parser import parse_csv_logs
from src.storage import save_run_to_sqlite


def run_pipeline(config_path: str | Path = "config/rules_config.json") -> dict:
    cfg_file = Path(config_path)
    with cfg_file.open("r", encoding="utf-8") as f:
        cfg = json.load(f)

    parsed = parse_csv_logs(cfg["input_csv_path"])
    alerts = run_detection_rules(parsed["valid_events"], cfg.get("rules", {}))

    save_run_to_sqlite(
        db_path=cfg["sqlite_db_path"],
        events=parsed["valid_events"],
        alerts=alerts,
        total_valid=parsed["total_valid"],
        total_rejected=parsed["total_rejected"],
        reason_counts=parsed["reason_counts"],
    )

    return {
        "total_valid": parsed["total_valid"],
        "total_rejected": parsed["total_rejected"],
        "reason_counts": parsed["reason_counts"],
        "alerts": alerts,
        "db_path": cfg["sqlite_db_path"],
    }


if __name__ == "__main__":
    summary = run_pipeline()
    print("=== Security Log Analyzer Summary ===")
    print(f"Valid events parsed : {summary['total_valid']}")
    print(f"Malformed rejected  : {summary['total_rejected']} {summary['reason_counts']}")
    print(f"Alerts generated    : {len(summary['alerts'])}")
    print(f"Saved to SQLite DB  : {summary['db_path']}")
    for idx, al in enumerate(summary["alerts"], start=1):
        print(
            f"  [{idx}] ({al['severity']}) {al['rule_name']} | "
            f"rows={al['evidence_rows']} | {al['description']}"
        )