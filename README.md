# Integrated Cybersecurity Capstone

Fall 2026 · Dr. Muhammad Hataba · Team: Habiba Mostafa, Jana Ayman, Rowan Amr

| Folder | Course | System |
| --- | --- | --- |
| `software-security/` | Software Security (CNC 418) | AI Red Team agent |
| `fundamentals-of-cybersecurity/` | Fundamentals of Cybersecurity (CNC 411) | AI Blue Team defense pipeline |
| `it-security-risk-management/` | IT Security and Risk Management (CNC 419) | AI GRC and resilience platform |
| `integration/` | Bonus | The three systems as one platform (closed loop) |
| `shared/` | All three | Frozen API schemas (API-01 to API-04) and mock JSON data |

Each project runs on its own with the mock data in `shared/mock/` (Standalone mode),
or connected to the other two (Integrated mode, for the bonus challenge).

## Rules
- All work happens on a branch and goes into `main` through a pull request reviewed by another member.
- Never commit `.env` files, API keys or real personal data. gitleaks scans every push.
- Changes to `shared/schemas/` need the whole team's agreement.
