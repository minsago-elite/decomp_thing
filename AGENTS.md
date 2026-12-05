# Repository Conventions

- Commit and push frequently at meaningful checkpoints, especially before large rewrites, after passing verification, and before switching implementation direction.
- Keep commits focused enough that a failing or unwanted change can be understood and reverted without losing unrelated progress.
- Run the relevant tests or build checks before checkpoint commits when practical, and mention any skipped verification in the commit context.
- Do not create files or directories outside the repository root (`./`), including temporary files, logs, evidence, or Git worktrees.

## Project Planning

- Ghidra is a bundled application dependency linked through its Java APIs, not a separately installed prerequisite. Production analysis must not require `GHIDRA_HOME` or delegate to an external `analyzeHeadless` installation. Preserve isolated worker execution and authenticated oracle boundaries when migrating existing adapters.
- GitHub [milestones](https://github.com/minsago-elite/decomp_thing/milestones) and [issues](https://github.com/minsago-elite/decomp_thing/issues) are the source of truth for planned work and progress.
- Use milestones for project phases or outcomes. Use focused issues with explicit acceptance criteria for actionable work.
- Before starting planned work, check the relevant milestone and issue for current scope, dependencies, and status.
- Keep issue status and acceptance criteria current as work lands. Reference issues in commits; include an issue reference in a PR title or description only when that PR is intended to close the issue.
- Create or update a GitHub issue when new roadmap work is discovered. Do not add planning checklists to `ROADMAP.md`; it is retained only as a deprecated migration pointer.
- Files under `roadmap/` are historical design and benchmark context, not live project status, unless an active issue explicitly references them.

## Agent Orchestration and Model Routing

- Fetch and integrate the latest upstream state before implementation so branches do not drift unnecessarily. Keep pull requests ready for review when their implementation is ready.
- Use T3 orchestration for every subagent assignment and follow-up. Check `orchestrator_capabilities` before the first delegation and use supported provider, model and effort settings. Do not silently substitute a different provider or model when the requested one is unavailable; report the limitation and continue only with independent work.
- Always delegate to the newest available version of each model family, as listed by `orchestrator_capabilities` at dispatch time (for example, prefer `gpt-6.2-sol` over `gpt-6.1-sol`). Family names below (Opus, Sonnet, Fable, Sol, Astra, Luna) mean that newest version; do not pin older version numbers.
- Use Sol at high effort. When a Sol task needs more reasoning depth, assign Astra at high effort. Prefer xhigh for work assigned directly to Astra. Use high or xhigh for Opus, and medium, high or xhigh for Fable.
- Outside UI design, use Claude Opus only for general planning and review. For backend work, use Codex Sol as the technical middle layer for design decisions, integration and review, and Codex Luna for implementation.
- Delegate hard backend tasks with detailed implementation decisions to Fable or Astra when those agents are available. Keep the work focused on a concrete acceptance boundary and retain exact-source test and review evidence.
- For UI design, use Claude Opus through Claude Code at high or xhigh effort for design direction and implementation of the design. Frontend logic, API contracts, and browser qualification follow the non-design routing above. Use Claude Sonnet only when a second frontend implementation or review pass is useful. Preserve this UI routing unless the user explicitly authorizes an exception.
- Use the council skill when a change alters what the user sees. Internal changes use their normal engineering review.
- Fan out independent work when requested or when it shortens the critical path. Give each agent a separate Git worktree under the repository root. Assign implementation agents explicit file or module ownership and acceptance criteria. Agents share the repository and must preserve one another's changes.
- Delegate high-detail or high-impact work to the requested planning and review models before implementation. Verify the resulting artifacts and evidence before landing them.
- Commit focused checkpoints frequently and push them to the intended pull request. Do not merge while required checks are failing or pending or while Codex review threads remain unresolved.
- Do not delegate external messages, merges, publication or other irreversible actions unless the user has authorized that action.

## CI and Pull Requests

- Prefer GitHub Actions for primary verification and qualification. Use short local checks for fast feedback when practical.
- Do not poll a CI check that is expected to take longer than three minutes. Continue another useful task and check back later.
- Mark pull requests ready for review instead of leaving them as drafts.
- Do not request review from the Codex code review bot; it is added automatically when a commit is pushed to a ready pull request.
- Do not merge a pull request while required CI checks fail or are pending, or until all Codex code review bot reviews are resolved.
- For privileged commands on local hosts, use `doas` instead of `sudo`.

- Any repository procedure may be waived or overridden by an explicit user request.

## Repository Sanity Checks

- Milestone sanity checks cover every repository milestone.
- Before continuing planned work, verify the relevant milestone and issue status, dependencies, acceptance criteria, and current evidence.
- Check that closed issues have evidence matching their full acceptance criteria and intended scope; reopen or correct closure metadata when they were closed improperly.

## Milestone Completion Orchestration

- The active project goal is to finish every open milestone, prioritizing remaining UI milestone work and backend completion. Before implementation, audit all milestones and issues against the repository sanity checks above; work from GitHub's current scope and acceptance criteria, not assumptions.
- Follow the T3 delegation and model-effort rules above throughout milestone work.
- Backend: use Codex Sol as the technical middle layer/reviewer, Claude Opus for general planning and review where useful, and Codex Luna for implementation tasks. Keep Ghidra bundled through Java APIs, isolated worker execution, and authenticated oracle boundaries.
- UI design: use Claude Opus for design direction and implementation of the design at the effort levels above; use Claude Sonnet only where useful and available. Do not substitute backend model routing for UI work.
- Keep delegated tasks scoped to explicit milestone/issue acceptance criteria. Review delegated changes and evidence before landing them. Commit frequently at meaningful checkpoints, referencing the relevant issue, and push when practical.
- Keep worktrees and their temporary files under the repository root.
- `CLAUDE.md` must remain a symlink to `AGENTS.md` so Claude Code follows the same repository instructions.
