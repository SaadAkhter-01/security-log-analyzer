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