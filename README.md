# Security Log Analyzer and Automated Alert System

A modular Python security log analysis pipeline that parses CSV authentication logs, isolates malformed records, detects suspicious activity using configurable rules with row-level evidence, persists results in SQLite, and evaluates alert accuracy against ground-truth labels.

## Team & Supervision
- **Team Members:** Saad Akhtar (`S2024105052`), Amina Shahid (`S2024105034`)
- **Program:** BS Cyber Security (Year 1), University of Management and Technology (UMT), Lahore
- **Supervisor:** Sir Zeeshan Akram

## Project Structure
```text
security-log-analyzer/
├── config/
│   └── rules_config.json          # Input/output paths and detection rule thresholds
├── data/
│   ├── auth_logs.csv              # Synthetic authentication logs (valid, suspicious, malformed)
│   └── labels.csv                 # Ground-truth row labels for evaluation
├── docs/
│   ├── report_chapters_1_2.md     # Introduction & Literature Review
│   ├── report_chapters_3_4.md     # System Architecture, Rules, Storage & Evaluation
│   └── report_chapter_5_conclusion.md # Limitations, Future Work & Conclusion
├── output/
│   └── alerts.db                  # Generated SQLite database (events, alerts, run summary)
├── src/
│   ├── parser.py                  # CSV log parser, normalizer, and malformed row filter
│   ├── detector.py                # 4 rule-based detection checks with evidence_rows
│   ├── storage.py                 # SQLite persistence layer
│   ├── evaluator.py               # Precision, Recall, F1-score, and FPR evaluator
│   └── main.py                    # End-to-end pipeline runner
├── tests/
│   └── test_pipeline.py           # Automated unit tests (unittest)
└── weekly_log.md                  # Weekly progress log