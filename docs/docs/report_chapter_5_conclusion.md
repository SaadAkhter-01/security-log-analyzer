# Chapter 5: Limitations, Future Work, and Conclusion

## 5.1 Limitations
- **Dataset Scale and Format:** Evaluation was conducted on a small labeled authentication dataset (`data/auth_logs.csv` and `data/labels.csv`), and ingestion currently focuses on CSV inputs rather than live streaming log collectors or multi-format enterprise logs.
- **Static Thresholds:** Rule thresholds and sliding windows in `config/rules_config.json` are static and may require tuning when applied to larger or differently patterned environments.

## 5.2 Future Work
- Expand testing with larger, more diverse authentication and audit datasets to stress-test false-positive behavior and performance.
- Add real-time log tailing or webhook/email notification hooks on top of the SQLite alert store (`output/alerts.db`).
- Build a lightweight summary view or CLI query helper for inspecting stored alerts by severity or rule name.

## 5.3 Conclusion
The **Security Log Analyzer and Automated Alert System** delivers an end-to-end Python pipeline covering CSV parsing and malformed-row isolation, four rule-based detection checks with exact row-level evidence, SQLite persistence, automated unit testing, and quantitative evaluation (`TP=7`, `FP=0`, `FN=0`, `TN=5`, `Precision=1.0`, `Recall=1.0`, `F1=1.0`, `FPR=0.0`). The modular structure provides a clear foundation for further cybersecurity log-analysis work.