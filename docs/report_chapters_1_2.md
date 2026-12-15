# Report Draft — Chapters 1 and 2

**Project Title:** Security Log Analyzer and Automated Alert System  
**Course:** Cyber Security Y1  
**University:** University of Management and Technology (UMT)  
**Instructor:** Sir Zeeshan Akram  
**Team Members:** Saad Akhtar (S2024105052), Amina Shahid (S2024105034)

---

## Chapter 1: Introduction

### 1.1 Background
Modern authentication services, gateways, and portals generate continuous streams of log records containing timestamps, sources, event types, user accounts, IP addresses, and activity messages. Reviewing raw logs manually is slow and error-prone, while complex enterprise SIEM platforms can be heavy for introductory academic study.

### 1.2 Problem Statement
Ad-hoc log scripts often break when encountering malformed CSV rows (such as blank lines, missing fields, or invalid timestamps) and frequently generate noisy alerts without clear evidence or measurable accuracy. There is a need for a modular, local Python-based security log analyzer that safely parses and normalizes CSV logs, applies configurable rule-based detection logic, stores evidence-backed alerts in SQLite, and evaluates results using standard metrics.

### 1.3 Objectives
- Parse and normalize synthetic CSV authentication and activity logs (`auth_logs.csv`) while safely handling malformed records.
- Implement rule-based detection logic with configurable thresholds and time windows that produces evidence-backed alerts.
- Persist normalized events, alerts, and summary metrics in a local SQLite database.
- Evaluate detection performance against ground-truth labels (`labels.csv`) using Precision, Recall, F1-score, and False-Positive Rate (FPR).

### 1.4 Scope and Ethical Boundaries
- **Scope:** A modular Python tool developed over a 12-week schedule with structured documentation and automated/unit testing.
- **Ethical Boundaries:** Only synthetic log data is used in this project; no real personal data, confidential records, or unauthorized external systems are accessed or processed.

---

## Chapter 2: Background and Literature Review

### 2.1 Log Management and Incident Triage
Standard security guidance such as NIST SP 800-92 and NIST SP 800-61 Rev. 2 highlights the importance of structured log generation, normalization, retention, and incident handling workflows. Alerts should support analyst investigation with clear supporting evidence rather than being treated as automatic proof of compromise.

### 2.2 Threat Context and Rule-Based Detection
Frameworks such as MITRE ATT&CK help categorize authentication and access behaviors in context. Rule-based detection uses clear conditions, counts, and time windows to flag suspicious patterns while allowing threshold tuning to balance true detections against false positives.

### 2.3 Implementation Stack and Evaluation Metrics
Python's standard `csv` and `datetime` modules provide reliable CSV reading, validation, and timestamp handling, while SQLite provides lightweight local storage. To measure effectiveness objectively, the system compares detected alerts against labeled ground truth using Precision, Recall, F1-score, and False-Positive Rate.