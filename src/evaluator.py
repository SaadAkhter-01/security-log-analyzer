import csv
from pathlib import Path
from typing import Any


def load_ground_truth_labels(labels_path: str | Path) -> dict[int, str]:
    """Load row_number -> label mapping from labels.csv."""
    path = Path(labels_path)
    labels: dict[int, str] = {}
    with path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            row_num = int(str(row["row_number"]).strip())
            label = str(row["label"]).strip().lower()
            labels[row_num] = label
    return labels


def evaluate_alerts(
    alerts: list[dict[str, Any]], labels_path: str | Path
) -> dict[str, Any]:
    """
    Evaluate predicted suspicious rows (from alert evidence_rows) against ground-truth labels.
    - 'suspicious' rows are treated as actual positives (TP + FN)
    - 'normal' rows are treated as actual negatives (FP + TN)
    - 'malformed' rows are excluded from classification accuracy counts
    """
    ground_truth = load_ground_truth_labels(labels_path)

    predicted_positive_rows: set[int] = set()
    for al in alerts:
        for r in al.get("evidence_rows", []):
            predicted_positive_rows.add(int(r))

    tp = 0
    fp = 0
    fn = 0
    tn = 0

    for row_num, actual_label in ground_truth.items():
        if actual_label == "malformed":
            continue

        is_actual_pos = actual_label == "suspicious"
        is_pred_pos = row_num in predicted_positive_rows

        if is_actual_pos and is_pred_pos:
            tp += 1
        elif not is_actual_pos and is_pred_pos:
            fp += 1
        elif is_actual_pos and not is_pred_pos:
            fn += 1
        else:
            tn += 1

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1_score = (
        (2 * precision * recall) / (precision + recall)
        if (precision + recall) > 0
        else 0.0
    )
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1_score, 4),
        "fpr": round(fpr, 4),
        "predicted_positive_rows": sorted(predicted_positive_rows),
    }