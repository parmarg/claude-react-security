# react-security

A Claude Code plugin for reviewing the security of React, Next.js, Remix and
Vite front ends, and the API routes and Server Actions beside them.

| Piece | What it does |
|-------|--------------|
| `react-security-scan` skill | A read-only, approval-free sink scan (`scripts/scan.sh`): 16 checks (XSS sinks, raw-HTML Markdown, script URLs, computed redirects, tokens in Web Storage, secrets in `NEXT_PUBLIC_` / `VITE_` / `REACT_APP_`, hard-coded keys, postMessage, SSR state in scripts, Server Actions, CORS / CSP / cookies, prototype pollution, iframes, source maps), `.env` checks and a dependency audit (osv-scanner, else npm / pnpm / yarn audit). `--diff <base>` limits it to the lines a branch adds. |
| `react-security-review` skill | The checklist to triage the scan and review what grep cannot see: authorisation in route handlers and Server Actions, Server Component props, token storage, CSRF, CORS, CSP, third-party scripts, dependencies. Severity scale and report format. |
| `react-security-reviewer` subagent | Runs both, read-only, and reports only exploitable findings with source -> sink paths and fixes. |

No hooks. The scan needs bash, git and grep; the audit uses `osv-scanner` if
installed, else the project's package manager.

## Install

```bash
git clone https://github.com/parmarg/claude-react-security
claude --plugin-dir ./claude-react-security
```

or add the repository to a marketplace. In the Agent Orchestrator, add
`parmarg/claude-react-security` on the Agents page (Add plugin), folder empty.

## Try it

```bash
bash skills/react-security-scan/scripts/scan.sh path/to/web
bash skills/react-security-scan/scripts/scan.sh path/to/web --diff origin/main
```

MIT licence.
