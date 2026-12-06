---
name: react-security-review
description: Security review checklist for React, Next.js (App and Pages Router), Remix and Vite front ends and the BFF code next to them - XSS through dangerouslySetInnerHTML, refs, Markdown and URLs; open redirects; token and session storage; CSRF; secrets in the client bundle; Server Components and Server Actions; SSR serialisation; postMessage; CSP and headers; third-party scripts; file previews; prototype pollution; dependencies. Use when reviewing or writing front-end code that handles user data, auth, URLs, HTML or Markdown, when asked for a "React security review", "frontend security", "is this XSS-safe", or after react-security-scan to triage its hits.
---

# React security review

React escapes text and attribute values for you. Almost every front-end
vulnerability is a place where code steps around that, or trusts the browser
with something only a server can enforce. Review in this order: the scan, the
sinks, then the trust boundaries.

## 0. Scope and scan

- On a branch or pull request, review **what changed** (`git diff <base>...HEAD`)
  plus anything the change calls into. On request, the whole app.
- Run the **react-security-scan** skill first (`--diff <base>` on a branch), and
  triage each hit with sections 1 to 4.
- Know the stack: React version (`react` in package.json: 19 blocks
  `javascript:` URLs in rendered attributes, 18 and earlier only warn), the
  framework (Next.js App or Pages Router, Remix, Vite SPA), the Markdown / rich
  text libraries, and where auth lives (cookies, bearer tokens, a BFF).

## 1. XSS: anything that turns data into markup or code

- **`dangerouslySetInnerHTML`** with anything not a compile-time constant:
  sanitise with `DOMPurify.sanitize(html)` (`isomorphic-dompurify` under SSR)
  *at the sink*, not when the data was stored. Do not widen DOMPurify with
  `ADD_TAGS: ['script', 'iframe']`, `ADD_ATTR: ['on*']` or `ALLOW_UNKNOWN_PROTOCOLS`.
- **Refs and effects**: `ref.current.innerHTML = …`, `insertAdjacentHTML`,
  jQuery `.html()`, `document.write`, `Range.createContextualFragment` bypass
  React entirely. Same rule as above.
- **Markdown and rich text**: `react-markdown` is safe by default; `rehype-raw`
  makes it render HTML, so it then needs `rehype-sanitize` after it. `marked`,
  `markdown-it` (`html: true`), `showdown` and editors' HTML output fed to
  `dangerouslySetInnerHTML` need DOMPurify.
- **URLs in attributes** (`href`, `src`, `action`, `formAction`, `srcDoc`,
  `xlink:href`): a user-supplied URL needs a protocol allowlist:
  ```ts
  const safeUrl = (raw: string) => {
    try {
      const u = new URL(raw, window.location.origin);
      return ['http:', 'https:', 'mailto:'].includes(u.protocol) ? u.href : undefined;
    } catch { return undefined; }
  };
  ```
  `srcDoc` with user HTML is XSS even in a sandboxed frame unless the sandbox
  omits `allow-scripts` *and* `allow-same-origin`.
- **Code from strings**: `eval`, `new Function`, string `setTimeout`, dynamic
  `import()` of a user-chosen path.
- **Style injection**: `style={{ backgroundImage: \`url(${userUrl})\` }}` lets a
  user load attacker URLs (tracking, CSS exfiltration). Allowlist the URL.
- **SVG and uploads**: a user SVG shown with `<img src>` is inert; inlined with
  `dangerouslySetInnerHTML`, or opened via `<object>`, `<embed>`, `<iframe>` or
  a same-origin link, its scripts run. Serve uploads from another origin or with
  `Content-Disposition: attachment` and `Content-Type` set by the server.
- **Server-rendered state**: `JSON.stringify` does not escape `</script>` or
  `<!--`. Use `serialize-javascript` or `.replace(/</g, '\\u003c')` before
  inlining state in a `<script>`.

## 2. Navigation: open redirects and script URLs

- `?next=`, `?returnTo=`, `?redirect=`, OAuth `state`, and URLs from an API that
  feed `window.location`, `location.assign/replace`, `window.open`,
  `router.push`, `navigate`, `redirect()` or `<Navigate to>`: allow only a
  same-origin path, i.e. it starts with exactly one `/` and the second character
  is neither `/` nor `\` - or parse it and compare `origin` to an allowlist.
- `window.open(url, '_blank')` and `<a target="_blank">`: modern browsers imply
  `noopener`; add `rel="noopener noreferrer"` anyway for older ones and to keep
  the referrer (which may carry tokens in the URL) private.

## 3. Trust boundaries: what the browser must never decide

- **Authorisation lives on the server.** Hidden buttons, route guards,
  `isAdmin` in client state and disabled fields are UX, not security. For every
  mutation the UI offers, check the API / route handler / Server Action
  authenticates the caller *and* checks they may touch *that object* (IDOR:
  `/api/orders/:id` must check the order belongs to the caller or their tenant).
- **Next.js Server Actions and route handlers** are public HTTP endpoints even
  if only one component calls them. Each needs its own session check, an
  ownership check on every id it receives, and input validation (zod). Next.js
  checks `Origin` against `Host` for Server Actions: `serverActions.allowedOrigins`
  must not be widened to `*`. Middleware-only auth is not enough (it can be
  skipped by matcher gaps); check in the action or handler too.
- **Server Components leak what they pass down.** Every prop given to a
  `'use client'` component is serialised into the page. Pass DTOs, not ORM rows
  or user objects with password hashes, tokens or other people's data. Keep
  server-only modules behind `import 'server-only'`; consider
  `experimental_taintObjectReference` for secrets.
- **Secrets in the bundle**: anything under `NEXT_PUBLIC_`, `VITE_`,
  `REACT_APP_`, `EXPO_PUBLIC_`, `GATSBY_`, or imported into client code, is
  public. Publishable keys (Stripe `pk_`, Supabase anon, Firebase web config,
  Sentry DSN, Maps keys restricted by referrer) are fine; secret keys,
  service-role keys, signing keys and admin tokens are not.
- **Tokens and sessions**: session and refresh tokens in `HttpOnly; Secure;
  SameSite=Lax` (or `Strict`) cookies; short-lived access tokens in memory, not
  `localStorage` / `sessionStorage` / IndexedDB, which any XSS can read. Tokens
  never in URLs (they land in logs, history and `Referer`). Sign-out clears
  server-side sessions, not just client state.
- **CSRF**: with cookie auth, state-changing requests need `SameSite=Lax` or
  `Strict` *and* no state change on GET, plus a CSRF token or an
  `Origin`/custom-header check for cross-site-capable endpoints. CORS with
  `credentials: true` must name exact origins, never reflect `Origin` or use `*`.
- **postMessage**: a listener checks `event.origin === EXPECTED_ORIGIN` (exact
  string, not `includes` / `endsWith`) before reading `event.data`, and treats
  the data as untrusted. Senders name the target origin, never `"*"`, when the
  message carries anything private.
- **Prototype pollution**: deep merges (`_.merge`, `_.set`, `defaultsDeep`,
  `deepmerge`, hand-written recursive merges) of parsed JSON, query strings
  (`qs`) or `postMessage` data can set `__proto__` / `constructor.prototype`.
  Validate the shape first or merge into `Object.create(null)`.

## 4. Platform and supply chain

- **Headers / CSP**: a `Content-Security-Policy` without `'unsafe-inline'` or
  `'unsafe-eval'` in `script-src` (nonces or hashes instead), `frame-ancestors`
  (or `X-Frame-Options`) against clickjacking, `Strict-Transport-Security`,
  `X-Content-Type-Options: nosniff`, `Referrer-Policy`. Check
  `next.config.*` `headers()`, the middleware, or the CDN / server config.
- **Third-party scripts**: tags from a CDN need `integrity` (SRI) and
  `crossorigin`, or self-hosting; tag managers can inject anything, so they
  count as code you ship.
- **Dependencies**: production dependencies with known high / critical
  advisories (the scan's audit), packages pinned to a git URL or a tarball,
  `postinstall` scripts in new dependencies, typosquats of popular names. A
  new dependency in the diff deserves a look at its weekly downloads and
  maintainer.
- **Errors and telemetry**: no tokens, passwords, full request bodies or other
  users' personal data in `console.log`, Sentry breadcrumbs, analytics events
  or error messages shown to users.
- **Source maps** served in production expose the full client source.

## Reporting

For each finding that survives triage:

```
[SEVERITY] Title - path/to/file.tsx:LINE
Source -> sink: where the attacker-controlled value comes from and the code path to the sink.
Impact: what an attacker gets, and what they need (a logged-in victim who clicks a link, any visitor, another tenant's admin...).
Fix: the smallest change that closes it, with code.
```

Severity: **critical** - script execution or account takeover for any visitor
with no interaction, or a secret key in the bundle; **high** - stored XSS,
token theft, auth or tenant bypass, Server Action without an ownership check;
**medium** - reflected XSS or open redirect needing a click, missing origin
check, CSRF on a low-impact action; **low** - hardening (CSP, SRI, source maps,
`rel`).

End with what you checked and found fine, so the reader knows the coverage. Do
not report theoretical issues with no reachable source, and do not pad: one
real finding beats ten maybes. When you are asked to fix, fix the root cause at
the sink or the boundary, add a test that the hostile input is neutralised
(for example that `<img src=x onerror=alert(1)>` renders as text or is stripped),
and do not weaken a sanitiser to make a test pass.
