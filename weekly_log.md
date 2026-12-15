# Weekly Log

## Week 1
- Formed team of two: Saad Akhtar (S2024105052) and Amina Shahid (S2024105034)
- Course: Cyber Security Y1 | Instructor: Sir Zeeshan Akram | University: UMT
- Installed Git, configured Git user name/email, created GitHub repository (`security-log-analyzer`), and set up folders (`src`, `config`, `data`, `tests`, `output`, `docs`) and base files (`README.md`, `requirements.txt`, `weekly_log.md`, `.gitignore`)
- Drafted project proposal and added Amina Shahid as collaborator on GitHub
- Tasks: Saad - Git setup, repository & proposal; Amina - Python setup, proposal & collaboration
- Blockers: Confirm submission channel, format, submitter rule, and exact deadline with instructor

## Week 2
- Selected CSV (`auth_logs.csv`) as the primary log format
- Created/updated `docs/literature_matrix.md` with credible sources and project gap analysis
- Created `docs/dataset_notes.md` with raw CSV fields, initial normalized event schema, and malformed-record handling rules
- Tasks: Saad - literature matrix & dataset schema notes; Amina - review log fields & schema alignment
- Blockers: none
## Week 3
- Created synthetic dataset (`data/auth_logs.csv`) with normal events, suspicious authentication/access patterns, and malformed rows
- Created ground-truth labels file (`data/labels.csv`) mapping dataset rows to `normal`, `suspicious`, and `malformed`
- Started planning and drafting report Chapters 1 and 2 (Introduction, Problem Statement, and Background/Literature Review)
- Tasks: Saad - synthetic dataset, ground-truth labels, and report Chapters 1–2 draft; Amina - review synthetic test cases and cross-check label consistency
- Blockers: none
## Week 4
- Added rule and path configuration in `config/rules_config.json`
- Implemented CSV log parser and event normalizer in `src/parser.py` with UTC timestamp parsing and malformed-row rejection tracking
- Tested `src/parser.py` against `data/auth_logs.csv` (12 valid events, 3 rejected malformed rows)
- Tasks: Saad - config schema, CSV parser/normalizer, and parser testing; Amina - review parsing rules and test edge cases
- Blockers: none
## Week 5
- Implemented four rule-based detection functions and an evidence-backed alert engine in `src/detector.py` driven by `config/rules_config.json`
- Verified detection output against `data/auth_logs.csv` with `src/parser.py`, confirming alerts and supporting `evidence_rows`
- Tasks: Saad - detection rules, alert engine, and verification runs; Amina - review rule thresholds, severities, and alert evidence fields
- Blockers: none
## Week 6
- Implemented SQLite storage module in `src/storage.py` (`events`, `alerts`, and `run_summaries` tables) persisting normalized events, evidence-backed alerts, and run stats to `output/alerts.db`
- Added end-to-end pipeline runner in `src/main.py` and verified full execution (`12` valid events, `3` rejected malformed rows, `5` alerts saved to SQLite)
- Tasks: Saad - SQLite schema/storage module, main pipeline runner, and end-to-end run; Amina - verify database tables/records and review pipeline output
- Blockers: none
## Week 7
- Implemented evaluation module in `src/evaluator.py` comparing alert `evidence_rows` against `data/labels.csv` (`suspicious`, `normal`, `malformed`)
- Computed Precision, Recall, F1-score, and False-Positive Rate (FPR) on `data/auth_logs.csv` (`TP=7`, `FP=0`, `FN=0`, `TN=5`, `Precision=1.0`, `Recall=1.0`, `F1=1.0`, `FPR=0.0`)
- Tasks: Saad - evaluation logic and metric verification run; Amina - review confusion matrix counts (`TP/FP/FN/TN`) and edge-case labels
- Blockers: none
## Week 8
- Added automated unit tests in `tests/test_pipeline.py` covering CSV parsing/malformed row handling, threat detection rules, and evaluation metrics
- Verified test suite passes cleanly (`OK`) with `unittest`
- Tasks: Saad - unit test implementation and verification; Amina - review test cases and plan remaining report sections
- Blockers: none
## Week 9
- Drafted report Chapters 3 and 4 in `docs/report_chapters_3_4.md` covering system architecture, the four detection rules, SQLite storage, unit testing, and evaluation metrics
- Documented ground-truth evaluation results (`TP=7`, `FP=0`, `FN=0`, `TN=5`, `Precision=1.0`, `Recall=1.0`, `F1=1.0`, `FPR=0.0`)
- Tasks: Saad - Chapters 3 and 4 draft and metrics table; Amina - review architecture flow and rule descriptions
- Blockers: none
## Week 10
- Drafted report Chapter 5 in `docs/report_chapter_5_conclusion.md` covering limitations, future enhancements, and final project conclusions
- Reviewed end-to-end documentation coverage across Chapters 1–5
- Tasks: Saad - Chapter 5 draft and limitations/future work notes; Amina - review conclusion and verify metric alignment
- Blockers: none
## Week 11
- Updated `README.md` with complete project structure, team/supervision details, detection rules, run/test/evaluation commands, and ground-truth metrics
- Reviewed repository readiness for final demonstration and submission
- Tasks: Saad - README update and run command verification; Amina - final check of documentation and deliverables
- Blockers: none
## Week 12
- Completed final end-to-end verification of the pipeline (`src/main.py`), SQLite database (`output/alerts.db`), evaluation metrics (`src/evaluator.py`), and unit test suite (`tests/test_pipeline.py`)
- Finalized project documentation (`README.md` and `docs/report_chapters_1_2.md` through `docs/report_chapter_5_conclusion.md`) for final submission and viva/demo
- Tasks: Saad - final pipeline & test verification run and demo walkthrough; Amina - final report and presentation review
- Blockers: none