# Dataset & Initial Event Schema Notes (Week 2)

- **Course:** Cyber Security Y1
- **University:** University of Management and Technology (UMT)
- **Team Members:** Saad Akhtar (S2024105052), Amina Shahid (S2024105034)
- **Instructor:** Sir Zeeshan Akram
- **Chosen Log Format:** CSV (`auth_logs.csv`)
- **Data Policy:** Synthetic logs only; no real personal, confidential, or unauthorized system logs.

## Raw CSV Input Columns (Planned)
- `timestamp`: ISO-8601 format string (e.g., `2026-12-06T10:15:00Z`)
- `source`: Log origin (e.g., `auth_service`, `ssh_gateway`, `vpn_portal`)
- `event_type`: Event category (e.g., `LOGIN_FAILED`, `LOGIN_SUCCESS`, `ACCESS_DENIED`, `PRIVILEGE_CHANGE`, `EVENT_ACTIVITY`)
- `username`: Account name or identifier (e.g., `user_ali`, `svc_backup`, `admin_test`)
- `source_ip`: Originating IPv4/IPv6 address (e.g., `192.0.2.10`)
- `message`: Human-readable event detail

## Initial Normalized Event Schema
Every valid parsed record is normalized into a consistent structure:
- `timestamp` (UTC `datetime` / ISO string)
- `source` (trimmed string)
- `event_type` (uppercase normalized string)
- `username` (normalized string or `None` if not applicable)
- `source_ip` (validated string or `None` if missing/invalid)
- `message` (trimmed string)

## Handling Malformed Records (Planned)
- Blank lines, missing required fields, or invalid timestamps will not crash the analyzer.
- Valid records will be accepted and counted; malformed records will be rejected with a safe reason count.