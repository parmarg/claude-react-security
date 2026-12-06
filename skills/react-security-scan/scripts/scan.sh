#!/usr/bin/env bash
# React security sink scan. Read-only: it changes no file and installs nothing.
#
#   scan.sh [path] [--diff <base-ref>]
#
# path        folder to scan (default: the current directory)
# --diff REF  only report lines this branch added since REF (e.g. origin/main)
#
# Prints Markdown: one section per check with file:line hits, then the
# dependency audit. Every hit is a CANDIDATE to triage, not a finding.
# Exit code is always 0 unless the arguments are wrong.

set -u

ROOT="."
BASE=""
MAX_PER_CHECK="${REACT_SECURITY_MAX_HITS:-40}"

while [ $# -gt 0 ]; do
  case "$1" in
    --diff) BASE="${2:-}"; [ -n "$BASE" ] || { echo "--diff needs a ref" >&2; exit 2; }; shift 2 ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) ROOT="$1"; shift ;;
  esac
done

[ -d "$ROOT" ] || { echo "No such folder: $ROOT" >&2; exit 2; }
cd "$ROOT" || exit 2

IN_GIT=0
git rev-parse --is-inside-work-tree >/dev/null 2>&1 && IN_GIT=1

if [ -n "$BASE" ] && [ "$IN_GIT" = 0 ]; then
  echo "--diff needs a git checkout" >&2; exit 2
fi

SOURCES="'*.js' '*.jsx' '*.ts' '*.tsx' '*.mjs' '*.cjs' '*.vue' '*.svelte' '*.html'"
EXCLUDES="node_modules dist build out .next coverage storybook-static vendor"

# grep_sources <ERE> : file:line:text for every match in source files.
grep_sources() {
  local pattern="$1"
  if [ "$IN_GIT" = 1 ]; then
    local specs=()
    for s in '*.js' '*.jsx' '*.ts' '*.tsx' '*.mjs' '*.cjs' '*.vue' '*.svelte' '*.html'; do specs+=("$s"); done
    for e in $EXCLUDES; do specs+=(":(exclude,glob)**/$e/**"); done
    specs+=(':(exclude,glob)**/*.min.js' ':(exclude,glob)**/*.d.ts')
    git grep --untracked -I -n -E -e "$pattern" -- "${specs[@]}" 2>/dev/null
  else
    local excl=()
    for e in $EXCLUDES; do excl+=("--exclude-dir=$e"); done
    grep -rInE "${excl[@]}" --include='*.js' --include='*.jsx' --include='*.ts' --include='*.tsx' \
      --include='*.mjs' --include='*.cjs' --include='*.vue' --include='*.svelte' --include='*.html' \
      --exclude='*.min.js' --exclude='*.d.ts' -e "$pattern" . 2>/dev/null | sed 's|^\./||'
  fi
}

# Lines added since BASE, as file:line, for --diff.
ADDED=""
if [ -n "$BASE" ]; then
  ADDED="$(git diff --unified=0 --no-color "$BASE"...HEAD -- . 2>/dev/null | awk '
    /^\+\+\+ b\// { file = substr($0, 7); next }
    /^@@/ {
      split($3, a, ","); start = substr(a[1], 2); n = (a[2] == "" ? 1 : a[2]);
      for (i = 0; i < n; i++) print file ":" (start + i);
    }')"
fi

only_added() {
  if [ -z "$BASE" ]; then cat; return; fi
  # keep hits whose file:line is among the added lines
  awk -v added="$ADDED" 'BEGIN { n = split(added, a, "\n"); for (i = 1; i <= n; i++) keep[a[i]] = 1 }
    { split($0, p, ":"); if ((p[1] ":" p[2]) in keep) print }'
}

# Test files and stories are reported apart: rarely exploitable, still worth a glance.
not_tests() { grep -vE '(\.|/)(test|spec|stories|story)\.[cm]?[jt]sx?:|/(__tests__|__mocks__|e2e|cypress|playwright)/'; }

TOTAL=0
check() {
  local id="$1" severity="$2" title="$3" pattern="$4" advice="$5" exclude="${6:-}"
  local hits count
  hits="$(grep_sources "$pattern" | not_tests | only_added)"
  [ -z "$exclude" ] || hits="$(printf '%s\n' "$hits" | grep -viE "$exclude")"
  [ -n "$hits" ] || return 0
  count="$(printf '%s\n' "$hits" | wc -l | tr -d ' ')"
  TOTAL=$((TOTAL + count))
  printf '\n### %s · %s (%s) — %s hit(s)\n\n' "$id" "$title" "$severity" "$count"
  printf '%s\n\n' "$advice"
  printf '%s\n' "$hits" | head -n "$MAX_PER_CHECK" | awk '{ line = $0; if (length(line) > 220) line = substr(line, 1, 217) "..."; print "- `" line "`" }'
  if [ "$count" -gt "$MAX_PER_CHECK" ]; then
    printf -- '- … %s more (set REACT_SECURITY_MAX_HITS to see them)\n' "$((count - MAX_PER_CHECK))"
  fi
}

echo "# React security scan"
echo
printf 'Folder: `%s`' "$(pwd)"
[ -n "$BASE" ] && printf ' · only lines added since `%s`' "$BASE"
echo
echo
if [ -n "$BASE" ] && [ -z "$ADDED" ]; then
  echo "_No lines added since \`${BASE}\` (or the ref is unknown): nothing to report below but the dependency audit._"
  echo
fi
echo "Each hit is a candidate. Triage it with the react-security-review skill: is the value attacker-controlled, and does it reach the sink unsanitised?"

echo
echo "## Sinks and risky patterns"

check RS01 high "Raw HTML into the DOM" \
  'dangerouslySetInnerHTML|\.(inner|outer)HTML[[:space:]]*\+?=|insertAdjacentHTML[[:space:]]*\(|document\.write(ln)?[[:space:]]*\(|createContextualFragment[[:space:]]*\(' \
  'XSS unless the HTML is a constant or sanitised with DOMPurify (isomorphic-dompurify on the server) right before it is rendered.'

check RS02 high "Code from strings" \
  '(^|[^.[:alnum:]_])eval[[:space:]]*\(|new[[:space:]]+Function[[:space:]]*\(|set(Timeout|Interval)[[:space:]]*\([[:space:]]*["'"'"'`]' \
  'Executes text as code. Never with data from the URL, storage, an API or postMessage.'

check RS03 high "Markdown or HTML renderers with raw HTML on" \
  'rehype-raw|rehypeRaw|allowDangerousHtml|escapeHtml=\{?false|skipHtml=\{?false|sanitize:[[:space:]]*false|html:[[:space:]]*true' \
  'Raw HTML in rendered Markdown is XSS for user-written content. Add rehype-sanitize after rehype-raw, or DOMPurify on the output.'

check RS04 medium "javascript: and data: URLs" \
  '["'"'"'`]javascript:|["'"'"'`]data:text/html|["'"'"'`]vbscript:' \
  'Script URLs. React 19 blocks javascript: in rendered href/src/action; React 18 and below only warn, and window.open / location are never covered.'

check RS05 medium "Navigation to a computed URL (open redirect, script URL)" \
  '\.location(\.href)?[[:space:]]*=[[:space:]]*([^"'"'"'`=[:space:]]|`[^/])|(location\.(assign|replace)|window\.open|router\.(push|replace)|[^.[:alnum:]_]navigate|[^.[:alnum:]_]redirect)[[:space:]]*\(([^"'"'"'`)]|`[^/])' \
  'If the target comes from ?next= / ?returnUrl= / an API, allow only same-origin paths (starts with one "/", not "//" or "/\\") or an allowlist of hosts and the http(s) scheme.'

check RS06 low "Dynamic href / src / action" \
  '(href|src|action|formAction|srcDoc|poster|data)=\{[^}"'"'"'`]*([Uu]rl|URL|[Ll]ink|[Hh]ref|[Ss]rc|[Rr]edirect|[Nn]ext|[Rr]eturn|[Pp]aram|[Qq]uery|[Ss]earch|[Ll]ocation)' \
  'A URL from user data needs a protocol allowlist (http:, https:, mailto:) before it reaches an attribute.'

check RS07 high "Tokens or secrets in Web Storage" \
  '(local|session)Storage\.setItem[[:space:]]*\([^)]*(token|jwt|auth|session|secret|password|bearer|refresh|credential)|(local|session)Storage\[[^]]*(token|jwt|auth|secret|password)' \
  'Any XSS can read Web Storage. Keep session and refresh tokens in HttpOnly; Secure; SameSite cookies, access tokens in memory.'

check RS08 high "Secret-looking names in the client bundle" \
  '(process\.env\.(NEXT_PUBLIC|REACT_APP|EXPO_PUBLIC|GATSBY)_|import\.meta\.env\.(VITE|PUBLIC)_)[A-Z0-9_]*(SECRET|PRIVATE|PASSWORD|PASSWD|SERVICE_ROLE|ADMIN_KEY|SIGNING)' \
  'These prefixes are inlined into JavaScript every visitor downloads. Move the secret to the server and call it through an API route.'

check RS09 high "Hard-coded credentials" \
  '(sk_live_[0-9A-Za-z]{10,}|AKIA[0-9A-Z]{16}|gh[pousr]_[0-9A-Za-z]{30,}|xox[abp]-[0-9A-Za-z-]{10,}|-----BEGIN[A-Z ]*PRIVATE KEY-----|([Aa]pi_?[Kk]ey|API_KEY|[Ss]ecret|SECRET|[Pp]assword|PASSWORD)["'"'"']?[[:space:]]*[:=][[:space:]]*["'"'"'][A-Za-z0-9_+/=.-]{16,}["'"'"'])' \
  'A credential in source is public once the bundle ships. Rotate it, then move it server side.' \
  'example|placeholder|your[-_]|xxxx|changeme|dummy|fake|redacted|<[a-z_-]+>'

check RS10 medium "Cross-window messages (origin checks)" \
  '(window|self|top|globalThis)\.(addEventListener[[:space:]]*\([[:space:]]*["'"'"'`]message|onmessage[[:space:]]*=)|postMessage[[:space:]]*\([^)]*,[[:space:]]*["'"'"'`]\*' \
  'A window message listener must compare event.origin to an exact expected origin before using event.data; postMessage must name the target origin, not "*".'

check RS11 high "Server state serialised into a script tag" \
  '<script[^>]*>[^<]*\$\{|__html:[[:space:]]*JSON\.stringify|window\.__[A-Z_]+__[[:space:]]*=' \
  'JSON.stringify does not escape "</script>". Use serialize-javascript, or replace "<" with "\\u003c" before inlining.'

check RS12 medium "Next.js Server Actions and route handlers (check auth in each)" \
  '^[[:space:]]*["'"'"']use server["'"'"']|export[[:space:]]+(async[[:space:]]+)?function[[:space:]]+(GET|POST|PUT|PATCH|DELETE)[[:space:]]*\(' \
  'Each Server Action and route handler is a public endpoint: it must authenticate, authorise the object it touches, and validate its input itself (zod), whatever the UI hides.'

check RS13 medium "Wide-open CORS, CSP or cookie settings" \
  'Access-Control-Allow-Origin["'"'"']?[[:space:]]*[,:][[:space:]]*["'"'"']\*|unsafe-inline|unsafe-eval|httpOnly:[[:space:]]*false|sameSite:[[:space:]]*["'"'"']?none|allowedOrigins:[[:space:]]*\[[^]]*\*' \
  'Check each: no credentialed CORS with "*", no unsafe-inline/unsafe-eval in script-src, session cookies HttpOnly and SameSite=Lax or Strict.'

check RS14 medium "Prototype pollution via merges of untrusted objects" \
  '(_\.|lodash\.|lodash/)(merge|mergeWith|defaultsDeep|set|setWith|zipObjectDeep)[[:space:]]*\(|deepmerge[[:space:]]*\(|Object\.assign[[:space:]]*\([^,]+,[[:space:]]*(req\.|query|params|body|searchParams|JSON\.parse)' \
  'Deep merges of parsed JSON or query strings can set __proto__. Validate the shape first, or merge into Object.create(null).'

check RS15 low "iframes and embeds (sandbox?)" \
  '<(iframe|embed|object)[[:space:]]' \
  'User-supplied or third-party frames need sandbox and an allow-list for src; never render user SVG or HTML in a same-origin frame.'

check RS16 low "Production source maps" \
  'productionBrowserSourceMaps:[[:space:]]*true|sourcemap:[[:space:]]*(true|["'"'"']inline)' \
  'Public source maps expose the full client source and comments. Upload them to your error tracker instead of serving them.'

[ "$TOTAL" -gt 0 ] || { echo; echo "_No candidate sinks found._"; }

echo
echo "## Secrets in env files"
echo
ENV_HITS=""
for f in $(ls -a 2>/dev/null | grep -E '^\.env(\..+)?$' | grep -vE '\.example$|\.sample$|\.template$'); do
  h="$(grep -nE '^(NEXT_PUBLIC|REACT_APP|VITE|EXPO_PUBLIC|PUBLIC|GATSBY)_[A-Z0-9_]*(SECRET|PRIVATE|PASSWORD|PASSWD|SERVICE_ROLE|ADMIN_KEY|SIGNING)[A-Z0-9_]*=' "$f" 2>/dev/null | cut -d= -f1)"
  [ -n "$h" ] && ENV_HITS="${ENV_HITS}$(printf '%s\n' "$h" | sed "s|^|- \`$f:|; s|\$|\` (value not shown)|")
"
  if [ "$IN_GIT" = 1 ] && git ls-files --error-unmatch "$f" >/dev/null 2>&1; then
    ENV_HITS="${ENV_HITS}- \`$f\` is committed to git: check it holds no real credentials
"
  fi
done
if [ -n "$ENV_HITS" ]; then printf '%s' "$ENV_HITS"; else echo "_None._"; fi

echo
echo "## Dependencies"
echo
# A workspace keeps its lockfile at the root: audit there when this folder has none.
if [ ! -f package-lock.json ] && [ ! -f pnpm-lock.yaml ] && [ ! -f yarn.lock ] && [ "$IN_GIT" = 1 ]; then
  top="$(git rev-parse --show-toplevel)"
  if [ -f "$top/package-lock.json" ] || [ -f "$top/pnpm-lock.yaml" ] || [ -f "$top/yarn.lock" ]; then
    echo "(audited at the repository root, \`$top\`, where the lockfile is)"
    echo
    cd "$top" || exit 0
  fi
fi
if command -v osv-scanner >/dev/null 2>&1; then
  echo "osv-scanner (lockfiles under this folder):"
  echo
  echo '```'
  { osv-scanner scan source -r . 2>/dev/null || osv-scanner -r . 2>/dev/null; } | tail -n 60
  echo '```'
elif [ -f package-lock.json ] && command -v npm >/dev/null 2>&1; then
  echo "npm audit --omit=dev (production dependencies):"
  echo
  npm audit --omit=dev --json 2>/dev/null | node -e '
    let s = ""; process.stdin.on("data", d => s += d).on("end", () => {
      let j; try { j = JSON.parse(s); } catch { console.log("_npm audit gave no JSON (offline or no lockfile?)._"); return; }
      const v = j.vulnerabilities || {};
      const rows = Object.values(v).filter(x => ["critical","high","moderate"].includes(x.severity))
        .sort((a, b) => ["critical","high","moderate"].indexOf(a.severity) - ["critical","high","moderate"].indexOf(b.severity));
      const m = (j.metadata || {}).vulnerabilities || {};
      console.log(`critical ${m.critical||0} · high ${m.high||0} · moderate ${m.moderate||0} · low ${m.low||0}\n`);
      for (const x of rows.slice(0, 30)) {
        const via = (x.via || []).map(y => typeof y === "string" ? y : y.title).filter(Boolean).slice(0, 2).join("; ");
        const fix = x.fixAvailable === true ? "fix available" : x.fixAvailable ? `fix: ${x.fixAvailable.name}@${x.fixAvailable.version}` : "no fix yet";
        console.log(`- ${x.severity} \`${x.name}\` ${x.range} — ${via} (${fix}${x.isDirect ? ", direct" : ""})`);
      }
    });' 2>/dev/null || echo "_npm audit failed._"
elif [ -f pnpm-lock.yaml ] && command -v pnpm >/dev/null 2>&1; then
  echo '```'; pnpm audit --prod 2>/dev/null | tail -n 40; echo '```'
elif [ -f yarn.lock ] && command -v yarn >/dev/null 2>&1; then
  echo '```'; { yarn npm audit --environment production 2>/dev/null || yarn audit --groups dependencies 2>/dev/null; } | tail -n 40; echo '```'
else
  echo "_No osv-scanner, and no lockfile with its package manager here: skipped._"
fi

exit 0
