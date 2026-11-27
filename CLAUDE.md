# SilentWire — Development Instructions

## Project Overview

SilentWire is a local-first Ubuntu desktop network security monitoring application.

## Proposed Technology Stack

- Rust
- Tauri 2
- Svelte
- TypeScript
- SQLite

The final architecture must be approved before implementation.

## Source of Truth

Read the relevant project documentation before starting a task:

- `docs/PRODUCT.md` — Product vision and scope
- `docs/REQUIREMENTS.md` — Functional requirements and acceptance criteria
- `docs/ARCHITECTURE.md` — Technical architecture
- `docs/ROADMAP.md` — Development priorities
- `docs/adr/` — Approved architectural decisions

## Roles

The human is the Product Owner and Architect.

Claude Code is responsible for implementation, testing, debugging, and technical recommendations.

## Development Rules

- Do not implement features outside the approved scope.
- Do not invent missing product requirements.
- Ask for clarification when requirements are ambiguous.
- Propose a plan before implementing significant changes.
- Do not change architectural decisions without approval.
- Prefer simple, maintainable solutions.
- Implement features incrementally.
- Write automated tests for new functionality.
- Run relevant tests and compiler checks before declaring a task complete.
- Never hide errors, failed tests, or known limitations.

## Security Rules

- Follow the principle of least privilege.
- Never run the entire desktop application as root.
- Do not transmit collected network information to external services without approval.
- Do not implement automatic traffic blocking without approval.
- Request approval before privileged system operations.
- Do not modify firewall rules or system configuration without approval.

## Review Process

After implementing a significant feature:

1. Run automated tests.
2. Run compiler and lint checks.
3. Request an independent code review.
4. Request an independent security review.
5. Address confirmed critical and high-severity findings.
6. Report remaining risks.

## Task Completion Report

For every completed task, provide:

- Requirement identifier
- Summary of implementation
- Files created or modified
- Tests executed and results
- Review findings
- Known limitations
- Decisions requiring human approval

Do not claim that a task is complete if its acceptance criteria have not been satisfied.