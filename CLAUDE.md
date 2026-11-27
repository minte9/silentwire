# SilentWire — Development Instructions

## Project Overview

SilentWire is a local-first Ubuntu desktop network security monitoring application.

## Technology Stack

- Rust (all components)
- Native Rust GUI: egui/eframe (accepted, conditional on Ubuntu 20.04 compatibility validation; see `docs/adr/0003-ui-toolkit-egui.md`)
- Target platform: Ubuntu 20.04 LTS and later, amd64
- SQLite: deferred until a requirement needs persistence

See `docs/adr/` for the decisions behind the stack. Tauri, Svelte and TypeScript were
replaced because Tauri 2 does not support Ubuntu 20.04 (ADR-0002).

## Source of Truth

Read the relevant project documentation before starting a task:

- `docs/PRODUCT.md` — Product vision and scope
- `docs/REQUIREMENTS.md` — Functional requirements and acceptance criteria
- `docs/ARCHITECTURE.md` — Technical architecture
- `docs/ROADMAP.md` — Development priorities
- `docs/DEVELOPMENT.md` — Definition of Done, mandatory checks, review severity, performance validation
- `docs/DECISIONS.md` — Product Owner decision log
- `docs/plans/` — Milestone implementation plans
- `docs/adr/` — Approved architectural decisions

## Roles

The human is the Product Owner and Architect.

Claude Code is responsible for implementation, testing, debugging, and technical recommendations.

## Delegation and Approval Policy

Within an explicitly approved milestone, Claude Code may, without further approval:

- Modify files in the repository.
- Implement the features in the approved scope.
- Execute builds, tests, checks and the milestone's validation commands.
- Fix bugs.
- Create local commits on the milestone branch.

Explicit approval from the Product Owner is required before:

- Starting a new milestone.
- Changing approved product requirements.
- Changing approved architectural decisions.
- Installing dependencies (Rust crates, toolchains, Cargo tools, system packages).
- Performing privileged operations (`sudo`, capabilities, root).
- Modifying operating system configuration.
- Merging into the default branch (`master`).
- Pushing to a remote repository.

Reversibility is not a substitute for approval: an action that is easy to undo still
requires approval if it falls into one of the categories above.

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
2. Run compiler and lint checks (`scripts/check.sh`, see `docs/DEVELOPMENT.md` §2).
3. Request an independent architecture review (`architecture-reviewer` agent).
4. Request an independent code review (`code-reviewer` agent).
5. Request an independent security review (`security-reviewer` agent).
6. Address confirmed critical and high-severity findings.
7. Report remaining risks.

Reviewer agents are defined in `.claude/agents/` and are read-only.
A milestone is complete only when the Definition of Done in `docs/DEVELOPMENT.md` §1 is met.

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