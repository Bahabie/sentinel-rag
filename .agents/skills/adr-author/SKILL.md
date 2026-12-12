---
name: adr-author
description: Create or update MADR v4 Architecture Decision Records in docs/decisions/ with Y-statements, verification dates, and drift triggers.
---

<objective>
Author concise MADR v4 Architecture Decision Records in `docs/decisions/ADR-NNN-title.md` for major architectural tradeoffs.
</objective>

<requirements>
Every ADR must include:
1. Status, Date, `Last verified` date, and concrete `Drift triggers` (conditions that require revisiting the decision).
2. A one-sentence Y-statement summary at the top ("In the context of X, facing Y, we decided for Z, to achieve A, accepting B").
3. Considered alternatives with concrete pros/cons and rejected reasons.
4. Security, cost, and operational consequences.
</requirements>
