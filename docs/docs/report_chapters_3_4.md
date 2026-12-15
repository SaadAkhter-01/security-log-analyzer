# Chapter 3: System Architecture and Detection Rules

## 3.1 Pipeline Overview
The **Security Log Analyzer and Automated Alert System** follows a modular, configuration-driven pipeline implemented in Python:

1. **Configuration (`config/rules_config.json`):** Defines input CSV path (`data/auth_logs.csv`), SQLite output database path (`output/alerts.db`), and detection thresholds/time windows.
2. **Parsing & Normalization (`src/parser.py`):** Reads CSV authentication logs, validates timestamps and required fields, normalizes events, and isolates malformed rows with rejection reason counts.
3. **Threat Detection Engine (`src/detector.py`):** Evaluates normalized events across four detection rules and attaches exact `evidence_rows` to every generated alert.
4. **Persistence (`src/storage.py`):** Stores parsed events, generated alerts, and run summary statistics in SQLite (`output/alerts.db`).
5. **Evaluation (`src/evaluator.py`):** Compares alert `evidence_rows` against ground-truth labels in `data/labels.csv` (`suspicious`, `normal`, `malformed`).

## 3.2 Detection Rules
- **Brute-Force Failed Logins:** Flags repeated failed authentication attempts for a user/source within a configured sliding time window.
- **Success After Failures:** Flags a successful login occurring shortly after prior failed authentication attempts within the configured window.
- **Privilege Change:** Flags sensitive privilege or role modification actions (`role_change`, `privilege_escalation`, `sudo_grant`).
- **Repeated Access Denied:** Flags repeated access-denied events within the configured window.

---

# Chapter 4: Implementation, Storage, and Evaluation Results

## 4.1 SQLite Storage and Automated Testing
Pipeline execution is orchestrated by `src/main.py` and persisted to SQLite (`output/alerts.db`). Automated unit tests in `tests/test_pipeline.py` verify malformed row handling during CSV parsing, rule execution, and metric calculation using Python's `unittest` framework.

## 4.2 Ground-Truth Evaluation Metrics
Evaluating generated alert `evidence_rows` against `data/labels.csv` (excluding `malformed` rows from classification accuracy counts) produced:

| Metric | Value | Notes |
| :--- | :--- | :--- |
| **True Positives (TP)** | `7` | Suspicious rows correctly flagged |
| **False Positives (FP)** | `0` | Normal rows incorrectly flagged |
| **False Negatives (FN)** | `0` | Suspicious rows missed |
| **True Negatives (TN)** | `5` | Normal rows correctly left unflagged |
| **Precision** | `1.0` | `TP / (TP + FP)` |
| **Recall** | `1.0` | `TP / (TP + FN)` |
| **F1-Score** | `1.0` | Harmonic mean of Precision and Recall |
| **False-Positive Rate (FPR)** | `0.0` | `FP / (FP + TN)` |