# Integrated Cybersecurity Capstone

Fall 2026 · Dr. Muhammad Hataba · Team: Habiba Mostafa, Jana Ayman, Rowan Amr

| Folder | Course | System |
| --- | --- | --- |
| `red-418/` | CNC 418 Software Security | AI Red Team agent |
| `blue-411/` | CNC 411 Fundamentals of Cybersecurity | AI Blue Team defense pipeline |
| `grc-419/` | CNC 419 IT Security and Risk Management | AI GRC and resilience platform |
| `shared/` | All three | Frozen API schemas (API-01 to API-04) and mock JSON data |

Each project runs on its own with the mock data in `shared/mock/` (Standalone mode),
or connected to the other two (Integrated mode, for the bonus challenge).

## Rules
- All work happens on a branch and goes into `main` through a pull request reviewed by another member.
- Never commit `.env` files, API keys or real personal data. gitleaks scans every push.
- Changes to `shared/schemas/` need the whole team's agreement.
