# Literature Matrix — Security Log Analyzer and Automated Alert System

- **Course:** Cyber Security Y1
- **University:** University of Management and Technology (UMT)
- **Team Members:** Saad Akhtar (S2024105052), Amina Shahid (S2024105034)
- **Instructor:** Sir Zeeshan Akram
- **Primary Log Format:** CSV

## Sources Matrix

| # | Title | Author / Organization | Year / Version | URL / DOI | Access Date | Key Takeaway for Project |
|---|---|---|---|---|---|---|
| 1 | Computer Security Incident Handling Guide (NIST SP 800-61 Rev. 2) | National Institute of Standards and Technology (NIST) | 2012 (Rev. 2) | https://csrc.nist.gov/publications/detail/sp/800-61/rev-2/final | December 13, 2026 | Helps structure incident detection, event correlation, evidence recording, and analyst triage without treating every alert as confirmed proof. |
| 2 | MITRE ATT&CK Enterprise Matrix | The MITRE Corporation | Current Enterprise Matrix | https://attack.mitre.org/ | December 13, 2026 | Helps contextualize suspicious authentication patterns and access behavior while keeping detections tied to log evidence. |
| 3 | Python 3 Documentation: csv — CSV File Reading and Writing | Python Software Foundation | Python 3 | https://docs.python.org/3/library/csv.html | December 13, 2026 | Supports structured reading of CSV log rows and safe handling of malformed or incomplete records. |
| 4 | Python 3 Documentation: datetime — Basic Date and Time Types | Python Software Foundation | Python 3 | https://docs.python.org/3/library/datetime.html | December 13, 2026 | Supports timestamp normalization and time-window calculations for rule thresholds. |
| 5 | SQLite Documentation | SQLite Consortium | SQLite 3 | https://www.sqlite.org/docs.html | December 13, 2026 | Provides lightweight, local, persistent storage for normalized events, alerts, and summary results. |
| 6 | Windows Event Logging and Auditing Documentation | Microsoft Learn | Current Windows Docs | https://learn.microsoft.com/windows/ | December 13, 2026 | Guides consistent field selection (timestamp, event/account/source details, outcomes) during log normalization. |
| 7 | Guide to Computer Security Log Management (NIST SP 800-92) | Karen Kent, Murugiah Souppaya (NIST) | 2006 | https://doi.org/10.6028/NIST.SP.800-92 | December 13, 2026 | Defines log generation, normalization, retention, and automated log analysis practices for detecting security events. |

## Critical Comparison & Project Gap
- Enterprise SIEM tools are heavy and complex for foundational study, whereas simple ad-hoc scripts often crash on malformed rows or lack structured evaluation metrics.
- **Project Gap:** Build a clear, modular Python prototype on synthetic CSV logs with safe error handling, configurable rule thresholds/time windows, evidence-backed alerts, SQLite storage, and standard metrics (Precision, Recall, F1-score, False-Positive Rate).