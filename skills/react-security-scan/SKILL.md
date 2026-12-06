---
name: react-security-scan
description: Runs a fast, read-only scan of a React / Next.js / Vite front end for security sinks (dangerouslySetInnerHTML, innerHTML, eval, raw-HTML Markdown, javascript: URLs, computed redirects, tokens in localStorage, secrets in NEXT_PUBLIC_ / VITE_ / REACT_APP_ variables, hard-coded keys, postMessage, SSR state in script tags, Server Actions, CORS / CSP / cookie settings, prototype pollution, iframes, source maps) and audits dependencies. Needs no approval and installs nothing. Use before a security review, when asked to "scan the frontend", "check the React app for XSS", "find security bugs in the UI", or on the lines a branch adds (--diff).
allowed-tools: Bash Read Grep Glob
---

# React security scan

A grep-level first pass that lists **candidate** sinks with `file:line`, then a
dependency audit. It is fast (about a second on a large app), changes nothing,
installs nothing and asks nothing, so it runs unattended.

## Run it

```bash
# The whole front end (the folder holding package.json / src)
bash "${CLAUDE_PLUGIN_ROOT}/skills/react-security-scan/scripts/scan.sh" <folder>

# Only the lines this branch adds: the usual mode on a pull request
bash "${CLAUDE_PLUGIN_ROOT}/skills/react-security-scan/scripts/scan.sh" <folder> --diff origin/main
```

If `CLAUDE_PLUGIN_ROOT` is not set, run `scripts/scan.sh` from this skill's own
folder (next to this SKILL.md). `REACT_SECURITY_MAX_HITS=100` shows more hits a
check (default 40). Test files, stories, `e2e/`, `node_modules/`, build output,
`*.min.js` and `*.d.ts` are left out.

The dependency audit uses `osv-scanner` when it is on the PATH, else
`npm audit --omit=dev` / `pnpm audit --prod` / `yarn npm audit`, at the folder or,
in a workspace, at the repository root where the lockfile is. Without network it
says so and goes on.

## Then triage every hit

A hit is not a finding. For each one, read the code around it and decide, using
the **react-security-review** skill's checklist:

1. **Source**: can an attacker control the value? (URL, query string, route
   params, form input, API data another user wrote, Markdown, `postMessage`,
   Web Storage, a third-party API.) A constant or a value only the server's own
   code produces is not exploitable.
2. **Path**: does it reach the sink without a sanitiser, encoder or allowlist on
   the way (DOMPurify, rehype-sanitize, a protocol allowlist, a same-origin path
   check)?
3. **Impact**: what does the attacker get (script in the victim's session,
   token theft, redirect to a phishing page, data of another tenant)?

Report only what survives triage, with the source → sink path. Say which
checks had hits you dismissed and why in one line each, so a reader can see the
scan was triaged and not skipped.

## Checks

| Id | What it finds | Usual fix |
|----|---------------|-----------|
| RS01 | `dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `createContextualFragment` | Render text, or `DOMPurify.sanitize` right before the sink |
| RS02 | `eval`, `new Function`, string `setTimeout` / `setInterval` | Remove; pass functions |
| RS03 | `rehype-raw`, `allowDangerousHtml`, `escapeHtml={false}`, `sanitize: false`, markdown-it `html: true` | Add `rehype-sanitize` after `rehype-raw`, or drop raw HTML |
| RS04 | `javascript:`, `data:text/html`, `vbscript:` string literals | Remove; use `onClick` / buttons |
| RS05 | `location.href =`, `location.assign/replace`, `window.open`, `router.push`, `navigate`, `redirect` with a computed target | Same-origin path check or host allowlist |
| RS06 | `href` / `src` / `action` from a URL-like variable | Protocol allowlist (`http:`, `https:`, `mailto:`) |
| RS07 | Tokens, JWTs or passwords written to `localStorage` / `sessionStorage` | HttpOnly Secure SameSite cookie; access token in memory |
| RS08 | `NEXT_PUBLIC_` / `VITE_` / `REACT_APP_` / `EXPO_PUBLIC_` names containing SECRET, PRIVATE, PASSWORD, SERVICE_ROLE… | Keep it on the server; proxy through an API route |
| RS09 | Live keys (Stripe `sk_live_`, AWS `AKIA`, GitHub `ghp_`, Slack `xox*`), private keys, long literal secrets | Rotate, then move server side |
| RS10 | Window `message` listeners, `postMessage(…, "*")` | Check `event.origin` exactly; name the target origin |
| RS11 | Server state put in a `<script>` with `JSON.stringify` | `serialize-javascript`, or escape `<` as `<` |
| RS12 | `'use server'` files and Next.js route handlers | Authenticate, authorise the object and validate input in each |
| RS13 | `Access-Control-Allow-Origin: *`, `unsafe-inline`, `unsafe-eval`, `httpOnly: false`, `sameSite: none`, wildcard `allowedOrigins` | Tighten |
| RS14 | lodash `merge` / `set` / `defaultsDeep`, `deepmerge`, `Object.assign` of parsed input | Validate shape first; `Object.create(null)` targets |
| RS15 | `<iframe>`, `<embed>`, `<object>` | `sandbox`, a `src` allowlist |
| RS16 | Production source maps | Upload to the error tracker instead of serving |
| env | `.env*` files with secret-looking public names, `.env` files committed to git | Remove from git, rotate |

The scan cannot see data flow across files, authorisation logic, or business
rules: that is what the review skill and the `react-security-reviewer` subagent
are for.
