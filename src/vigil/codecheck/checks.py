"""Python checks for inputs where a single regex is the wrong tool.

Each function takes a CheckContext and returns Matches. Metadata (title, fix,
confidence, urgency, examples) lives in the YAML rule with `engine: python`.
"""

from __future__ import annotations

import re
from typing import Callable

from . import sql_migrations as sqlm
from .lockfiles import is_lockfile, parse as parse_lock
from .redact import find_secrets, jwt_role, redacted
from .stack import JS_EXT

PYTHON_CHECKS: dict[str, Callable] = {}
# Second look at the hits of a pattern rule: (project, rel, text, start, end) ->
# None to drop the hit, or (max urgency, max confidence).
REFINERS: dict[str, Callable] = {}

_TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|spec|e2e|cypress|playwright|__mocks__|"
                        r"\.storybook)/|\.(test|spec|stories)\.", re.I)


def register(rule_id: str):
    def deco(fn):
        PYTHON_CHECKS[rule_id] = fn
        return fn
    return deco


def refiner(rule_id: str):
    def deco(fn):
        REFINERS[rule_id] = fn
        return fn
    return deco


def _in_comment(text: str, offset: int) -> bool:
    start = text.rfind("\n", 0, offset) + 1
    before = text[start:offset]
    return bool(re.match(r"\s*(?://|\*|/\*|\{/\*|#)", before) or re.search(r"(?<!:)//", before))


def _selected_files(ctx, pred=lambda rel: True):
    for f in ctx.fs.files:
        if f.rel in ctx.fs.selected and pred(f.rel):
            yield f


# --- secrets -----------------------------------------------------------------------
_LOCAL_DB = re.compile(r"@(?:localhost|127\.0\.0\.1|0\.0\.0\.0|db|postgres|mysql|redis|"
                       r"host\.docker\.internal)(?::\d+)?(?:/|$)", re.I)


@register("SEC-001")
def sec001(ctx):
    out = []
    for f in _selected_files(ctx, lambda r: not is_lockfile(r)):
        text = f.text
        if not text:
            continue
        if ctx.fs.in_git and _KEY_FILES.search(f.rel) and not _env_example(f.rel):
            continue    # SEC-003 reports a committed (or committable) key file, with its secrets
        for h in find_secrets(text):
            if h.provider.startswith("Supabase service_role") and ctx.project.is_client(f.rel):
                continue    # SUPA-003 reports a service_role key in client code
            live = h.live
            if h.pattern is not None and h.pattern.name == "database-url" and \
                    _LOCAL_DB.search(text[h.start:h.end]):
                live = False
            urgency = 5 if live else 3
            out.append(ctx.match(f.rel, h.start, f"{h.provider} {redacted(h.value)}",
                                 urgency=urgency, confidence="high",
                                 variant="live" if live else "test",
                                 note=f"{h.provider} at line {ctx.index(f.rel).line(h.start)}: "
                                      f"{redacted(h.value)}"))
    return out


PUBLIC_PREFIX = r"(?:NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|PUBLIC_|GATSBY_|NUXT_PUBLIC_)"
_SECRET_WORDS = re.compile(
    r"SECRET|PRIVATE_?KEY|PASSWORD|PASSWD|DATABASE_URL|DB_URL|POSTGRES_URL|SERVICE_KEY|"
    r"WEBHOOK_(?:SECRET|KEY|TOKEN)|"
    r"(?:OPENAI|ANTHROPIC|CLAUDE|OPENROUTER|GEMINI|GOOGLE_AI|GENERATIVE_AI|GROQ|MISTRAL|COHERE|"
    r"DEEPSEEK|PERPLEXITY|ELEVENLABS|ELEVEN_LABS|REPLICATE|TOGETHER|FIREWORKS|HUGGINGFACE|HF|"
    r"STRIPE|RESEND|SENDGRID|MAILGUN|POSTMARK|TWILIO|AWS|GITHUB|SLACK|TELEGRAM|NOTION|AIRTABLE|"
    r"BREVO|MAILCHIMP|BUNNY|MUX|CLOUDINARY_API|PAYPAL|LEMON\w*|PADDLE)\w*_?(?:API_?KEY|KEY|TOKEN|"
    r"SECRET|AUTH)|"
    r"(?<![A-Z])(?:ACCESS|AUTH|API|BEARER|ADMIN|BOT|PERSONAL)_?TOKEN")
_PUBLIC_OK = re.compile(
    r"PUBLISHABLE|ANON|PUBLIC_KEY|SITE_KEY|SITEKEY|CLIENT_ID|APP_ID|PROJECT_ID|MEASUREMENT|"
    r"POSTHOG|SENTRY|MAPBOX|_DSN|_URL$|_HOST$|GTM|GA_|ANALYTICS|VAPID_PUBLIC|TURNSTILE_SITE|"
    r"RECAPTCHA_SITE|PIXEL|PLAUSIBLE|UMAMI|CLARITY|HOTJAR|INTERCOM_APP|CRISP|STORYBLOK_PREVIEW|"
    r"STRIPE_PK|STRIPE_PUBLIC|_ENABLED$|_FLAG$|_MODE$")
_ENV_REF = re.compile(
    r"(?:import\.meta\.env|process\.env|Deno\.env\.get\(\s*['\"])\.?\[?['\"]?"
    r"(?P<name>" + PUBLIC_PREFIX + r"[A-Z0-9_]+)")
_ENV_LINE = re.compile(
    r"^\s*(?:export\s+)?(?P<name>" + PUBLIC_PREFIX + r"[A-Z0-9_]+)\s*=\s*(?P<val>.*)$", re.M)
_CFG_KEY = re.compile(r"""["']?(?P<name>""" + PUBLIC_PREFIX + r"""[A-Z0-9_]+)["']?\s*[:=]""")
_BROWSER_LLM = re.compile(r"dangerouslyAllowBrowser\s*:\s*true|"
                          r"anthropic-dangerous-direct-browser-access")


def _secret_name(name: str) -> bool:
    if "SERVICE_ROLE" in name or "SERVICEROLE" in name:
        return False                 # SUPA-003
    rest = re.sub("^" + PUBLIC_PREFIX, "", name)
    if _PUBLIC_OK.search(rest):
        return False
    return bool(_SECRET_WORDS.search(rest))


def _is_env_file(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1]
    return name == ".env" or name.startswith(".env.")


def _env_example(rel: str) -> bool:
    return bool(re.search(r"\.(example|sample|template|dist|defaults?|schema)$", rel))


@register("SEC-002")
def sec002(ctx):
    out = []
    for f in _selected_files(ctx):
        rel, text = f.rel, f.text
        if rel.endswith(JS_EXT) or rel.endswith(".html"):
            for m in _ENV_REF.finditer(text):
                if _secret_name(m.group("name")):
                    out.append(ctx.match(rel, m.start(), m.group(0),
                                         note=f"public env var {m.group('name')}"))
            for m in _BROWSER_LLM.finditer(text):
                out.append(ctx.match(rel, m.start(), m.group(0),
                                     note="LLM SDK allowed in the browser"))
        elif _is_env_file(rel) and not _env_example(rel):
            for m in _ENV_LINE.finditer(text):
                val = m.group("val").strip().strip("'\"")
                if val and not val.startswith("${") and _secret_name(m.group("name")):
                    out.append(ctx.match(rel, m.start(), m.group("name"),
                                         note=f"public env var {m.group('name')} has a value"))
        elif rel.rsplit("/", 1)[-1] in ("vercel.json", "netlify.toml", "app.json") or \
                re.search(r"(^|/)app\.config\.(js|ts)$", rel):
            for m in _CFG_KEY.finditer(text):
                if _secret_name(m.group("name")):
                    out.append(ctx.match(rel, m.start(), m.group("name"),
                                         note=f"public env var {m.group('name')} in config"))
    return out


_KEY_FILES = re.compile(
    r"(^|/)(\.env|\.env\.local|\.env\.production|\.env\.development|\.env\.staging|"
    r"\.env\.[\w-]+\.local|\.env\.prod|id_rsa|id_dsa|id_ecdsa|id_ed25519|"
    r"service[-_]?account[\w.-]*\.json|serviceAccountKey[\w.-]*\.json|[\w.-]+\.pem|"
    r"[\w.-]+\.p12|[\w.-]+\.pfx|\.npmrc|\.pypirc|credentials\.json)$", re.I)


_PAYMENT_EVENTS = re.compile(
    r"['\"`](?:checkout\.session\.completed|payment_intent\.succeeded|invoice\.paid|"
    r"PAYMENT\.CAPTURE\.COMPLETED|order_created|subscription_payment_success|"
    r"transaction\.completed)['\"`]")


def _only_public_vars(text: str) -> bool:
    """Every value in the file is one the build ships to browsers anyway."""
    names = [m.group(1) for m in re.finditer(
        r"^\s*(?:export\s+)?([A-Za-z_]\w*)\s*=\s*['\"]?[^\s'\"#]", text, re.M)]
    return all((re.match(PUBLIC_PREFIX, n) and not _secret_name(n)) or
               re.fullmatch(r"SUPABASE_(?:URL|PROJECT_ID|ANON_KEY|PUBLISHABLE_KEY)", n) for n in names)


@register("SEC-003")
def sec003(ctx):
    out = []
    if not ctx.fs.in_git:
        return out
    for f in _selected_files(ctx):
        rel = f.rel
        if not _KEY_FILES.search(rel) or _env_example(rel):
            continue
        name = rel.rsplit("/", 1)[-1]
        if name in (".npmrc", ".pypirc") and not re.search(r"_authToken|password", f.text):
            continue
        if name.endswith(".pem") and "PRIVATE KEY" not in f.text:
            continue     # a public certificate is fine
        secrets = find_secrets(f.text)
        tracked = rel in ctx.fs.tracked
        state = "tracked by git" if tracked else "not covered by .gitignore"
        urgency = 5 if (tracked and secrets) else 3
        confidence = "low" if _is_env_file(rel) and not secrets and _only_public_vars(f.text) \
            else "high"
        note = f"{rel} is {state}" + (
            f" and contains {len(secrets)} secret(s): " + ", ".join(
                f"{h.provider} {redacted(h.value)}" for h in secrets[:5]) if secrets else "")
        out.append(ctx.match(rel, 0, f"{rel} {state}", urgency=urgency, note=note,
                             confidence=confidence, symbol=""))
    return out


# --- Supabase SQL ------------------------------------------------------------------
def _sql_model(ctx):
    cached = getattr(ctx.fs, "_sql_model", None)
    if cached is not None:
        return cached
    files = {f.rel: f.text for f in ctx.fs.files if f.rel.endswith(".sql")}
    cfg = next((f.text for f in ctx.fs.files if f.rel.endswith("supabase/config.toml")), "")
    model = sqlm.build(files, cfg)
    ctx.fs._sql_model = model
    return model


@register("SUPA-001")
def supa001(ctx):
    out = []
    model = _sql_model(ctx)
    if not any(f.rel.endswith(".sql") for f in ctx.fs.files):
        if ctx.project.has("supabase"):
            ctx.notes.append("SUPA-001/002: no SQL migrations in the repo, so Vigil cannot see "
                             "your database rules. Run `supabase db pull` to keep them in git.")
        return out
    if model.dynamic_rls:
        ctx.notes.append("SUPA-001: RLS is enabled in a dynamic loop in "
                         f"{', '.join(model.dynamic_rls[:3])}; tables it covers cannot be told "
                         "apart, so SUPA-001 is skipped for them.")
        return out
    for t in model.tables.values():
        if t.dropped or t.rls or t.schema not in model.exposed:
            continue
        lookup = bool(sqlm.LOOKUP_TABLES.match(t.name))
        out.append(ctx.match(t.path, t.offset, f"create table {t.schema}.{t.name}",
                             urgency=4 if lookup else 5, variant="lookup" if lookup else "",
                             note=f"{t.schema}.{t.name} has no RLS"))
    return out


@register("SUPA-002")
def supa002(ctx):
    out = []
    model = _sql_model(ctx)
    for p in model.policies:
        if p.dropped or p.restrictive or sqlm.only_system_roles(p.roles):
            continue
        if p.schema not in model.exposed and p.schema != "storage":
            continue
        table = model.tables.get((p.schema, p.table))
        if table is not None and table.dropped:
            continue
        u, c = sqlm.classify_expr(p.using), sqlm.classify_expr(p.check)
        cmd = p.command
        if cmd == "all" and p.using is None:
            cmd = "insert"       # FOR ALL with only WITH CHECK: only inserts get through
        kinds = {c} if cmd == "insert" else {u}
        kinds.discard(None)
        if not kinds:
            continue
        open_roles = {"public", "anon"} & set(p.roles)
        who = "anyone" if ("true" in kinds and open_roles) else "any logged-in user"
        target = f"{p.schema}.{p.table}" if p.schema != "public" else p.table
        note = f'{target}: policy "{p.name}" ({cmd} to {", ".join(p.roles)}) lets {who} '
        sensitive = bool(sqlm.SENSITIVE.search(p.table)) and \
            not sqlm.PUBLIC_CONTENT.search(p.table)
        if cmd == "select":
            note += "read every row"
            private = bool(sqlm.PRIVATE.search(p.table)) and not sqlm.PUBLIC_CONTENT.search(p.table)
            if p.schema == "storage":
                urgency, conf = 3, "medium"
            elif sqlm.SOCIAL.search(p.table) and not private:
                urgency, conf = 3, "low"
            elif private and who == "anyone":
                urgency, conf = 4, "high"
            elif private or (sensitive and not sqlm.STATED_PUBLIC.search(p.name)):
                urgency, conf = (4 if who == "anyone" else 3), "medium"
            elif sensitive:
                urgency, conf = 3, "medium"     # stated as public: worth one look
            else:
                urgency, conf = 3, "low"        # a catalogue, a list of posts: public by design
        elif cmd == "insert":
            urgency = 3
            conf = "low" if sqlm.OPEN_INBOX.search(p.table) else "medium"
            note += "insert rows (fine for a contact form or waitlist, if intended)"
        else:
            urgency, conf = (5, "high") if "true" in kinds else (4, "medium")
            note += f"{'change' if cmd != 'delete' else 'delete'} every row"
        out.append(ctx.match(p.path, p.offset, f"policy {p.name} on {target} {cmd}",
                             urgency=urgency, confidence=conf, note=note,
                             symbol=f"{target}:{p.name}"))
    return out


_SERVICE_ROLE_REF = re.compile(
    r"SERVICE_ROLE(?:_KEY)?|SERVICEROLE|service_role_key|supabaseAdmin|serviceRoleKey", re.I)
_PUBLIC_SR_ENV = re.compile(PUBLIC_PREFIX + r"[A-Z0-9_]*SERVICE_?ROLE[A-Z0-9_]*")


_SERVER_ONLY_ENV = re.compile(
    r"process\.env(?:\.|\[['\"])(?!" + PUBLIC_PREFIX + r")\w*SERVICE_?ROLE", re.I)


@register("SUPA-003")
def supa003(ctx):
    out = []
    for f in _selected_files(ctx):
        rel, text = f.rel, f.text
        if _TEST_PATH.search(rel):
            continue
        if "ervice" not in text and "ERVICE" not in text and "eyJ" not in text:
            continue
        seen_lines = set()
        if ctx.project.is_client(rel):
            for m in _SERVICE_ROLE_REF.finditer(text):
                ln = ctx.index(rel).line(m.start())
                if ln in seen_lines or _in_comment(text, m.start()):
                    continue
                seen_lines.add(ln)
                if _SERVER_ONLY_ENV.search(ctx.index(rel).line_text(ln)):
                    # Bundlers replace a variable without a public prefix with undefined.
                    out.append(ctx.match(rel, m.start(), m.group(0), urgency=3,
                                         confidence="medium", variant="server-module",
                                         note="module imported by browser code reads the "
                                              "service_role key; the key itself is not bundled, "
                                              "but keep this module server-only"))
                    continue
                out.append(ctx.match(rel, m.start(), m.group(0),
                                     note="service_role key referenced in browser code"))
            for h in find_secrets(text):
                if h.provider.startswith("Supabase service_role"):
                    out.append(ctx.match(rel, h.start, f"service_role JWT {redacted(h.value)}",
                                         note=f"service_role JWT literal {redacted(h.value)}"))
        if rel.endswith(JS_EXT) or _is_env_file(rel) or rel.endswith(
                ("vercel.json", "netlify.toml")):
            if _is_env_file(rel) and _env_example(rel):
                continue
            for m in _PUBLIC_SR_ENV.finditer(text):
                ln = ctx.index(rel).line(m.start())
                if ln in seen_lines:
                    continue
                seen_lines.add(ln)
                out.append(ctx.match(rel, m.start(), m.group(0),
                                     note=f"public env var {m.group(0)}"))
    return out


# --- auth ------------------------------------------------------------------------
_WRITE = re.compile(
    r"\.from\(\s*['\"`][\w.]+['\"`]\s*\)\s*\.(?:insert|update|upsert|delete)\s*\("
    r"|\b(?:prisma|db|tx|client)\s*\.\s*\w+\s*\.\s*(?:create|createMany|update|updateMany|upsert|"
    r"delete|deleteMany)\s*\("
    r"|\bdb\s*\.\s*(?:insert|update|delete)\s*\("
    r"|\.storage\s*\.from\([^)]*\)\s*\.(?:upload|remove|move|update)\s*\("
    r"|['\"`]\s*(?i:INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b"
    r"|\b[A-Z]\w*\s*\.\s*(?:updateOne|updateMany|deleteOne|deleteMany|findOneAndUpdate|"
    r"findByIdAndUpdate|findByIdAndDelete|insertMany)\s*\("
    r"|\b(?:session|db)\s*\.\s*(?:add|delete|merge)\s*\(|\.objects\s*\.\s*create\s*\(", re.S)
_ADMIN = re.compile(
    r"SERVICE_ROLE|service_role_key|serviceRoleKey|supabaseAdmin|firebase-admin|"
    r"admin\.firestore\(|getFirestore\(\s*adminApp|createAdminClient", re.I)
_AUTH = re.compile(
    r"\bauth\(\s*\)|getServerSession\s*\(|\bcurrentUser\s*\(|auth\s*\.\s*getUser\s*\(|"
    r"getClaims\s*\(|verifyIdToken\s*\(|jwt\s*\.\s*verify\s*\(|jwtVerify\s*\(|\bgetToken\s*\(|"
    r"getAuth\s*\(|auth\s*\.\s*getSession\s*\(|getUserFromRequest|getCurrentUser|"
    r"get_current_user|requireAuth|requireUser|requireAdmin|requireRole|withAuth|"
    r"isAuthenticated|ensureAuth|ensureAuthenticated|authenticate\s*\(|authorize\s*\(|"
    r"checkAuth|verifyAuth|validateUser|verifyUser|assertUser|getAuthUser|getUserOrThrow|"
    r"@login_required|@jwt_required|login_required\(|Depends\(\s*\w*(?:auth|user|token)\w*|"
    r"currentUser\b|clerkClient|validateRequest\s*\(|lucia|"
    r"constructEvent|construct_event|timingSafeEqual|compare_digest|constantTimeEqual|"
    r"verifyWebhookRequest\s*\(|createEmailWebhookHandler\s*\(|"      # Lovable: signed webhooks
    r"safeCompare|crypto\.subtle\.verify|verify-webhook-signature|"
    r"CRON_SECRET|INTERNAL_\w*SECRET|ADMIN_\w*(?:SECRET|TOKEN|KEY)\b|API_SECRET|"
    r"['\"]service_role['\"]\s*[!=]==?|[!=]==?\s*['\"]service_role['\"]|callerIsServiceRole|"
    r"\b(?:verify|validate|check|isValid)\w*(?:Signature|Hmac|HMAC|Token|Secret)\w*\s*\(|"
    r"crypto\.subtle\.(?:sign|verify)\s*\(\s*['\"]HMAC|createHmac\s*\(|hmac\.new\s*\(|"
    r"(?:===|!==|\.includes\(|\.startsWith\(|\.endsWith\()[^\n]{0,60}(?:Deno\.env\.get|process\.env|"
    r"os\.environ)[^\n]{0,40}(?:SERVICE_ROLE|SECRET|TOKEN|KEY)|"
    r"\.eq\(\s*['\"]\w*(?:token|secret)(?:_hash)?['\"]\s*,|"
    r"\.eq\(\s*['\"]\w+['\"]\s*,\s*\w*token\w*\s*\)",
    re.I)
_FORWARDED_JWT = re.compile(r"headers\s*:\s*\{\s*['\"]?Authorization['\"]?\s*:", re.I)
_DENY = re.compile(r"status\s*:\s*40[13]\b|,\s*40[13]\s*\)|status_code\s*=\s*40[13]|"
                   r"HTTPException\(\s*(?:status_code\s*=\s*)?40[13]")
_PUBLIC_BY_DESIGN = re.compile(r"turnstile|recaptcha|hcaptcha|rateLimit|rate_limit|ratelimit|"
                               r"checkRateLimit|limiter", re.I)
_NEXT_HANDLER = re.compile(
    r"export\s+(?:async\s+)?function\s+(?P<m>POST|PUT|PATCH|DELETE|GET)\b|"
    r"export\s+const\s+(?P<m2>POST|PUT|PATCH|DELETE|GET)\s*=")
_DEFAULT_EXPORT = re.compile(r"export\s+default\s+(?:async\s+)?(?:function)?|module\.exports\s*=")
_SERVE = re.compile(r"\bDeno\.serve\s*\(|\bserve\s*\(\s*(?:async\s*)?\(?|export\s+default\s*\{\s*"
                    r"(?:async\s+)?fetch")
_EXPRESS_ROUTE = re.compile(
    r"\b(?:app|router|api|server|route)\s*\.\s*(?P<m>post|put|patch|delete)\s*\(\s*"
    r"(?P<q>['\"`])(?P<path>[^'\"`]*)(?P=q)\s*,\s*(?P<args>[^\n]*)")
_PY_ROUTE = re.compile(
    r"@(?:app|router|bp|blueprint|api)\s*\.\s*(?:(?P<m>post|put|patch|delete)\s*\(|"
    r"route\s*\([^)]*methods\s*=\s*\[[^\]]*['\"](?P<m2>POST|PUT|PATCH|DELETE))", re.I)
_USE_SERVER_FN = re.compile(
    r"(?:export\s+)?async\s+function\s+(?P<n>\w+)\s*\([^)]*\)[^{]*\{\s*['\"]use server['\"]")
_EXPORT_FN = re.compile(r"export\s+(?:async\s+)?function\s+(?P<n>\w+)|"
                        r"export\s+const\s+(?P<n2>\w+)\s*=\s*async")
_MIDDLEWARE_AUTH = re.compile(
    r"getToken|auth\s*\(|getUser|getSession|clerkMiddleware|authMiddleware|withAuth|NextAuth|"
    r"updateSession|jwtVerify|verifyToken|cookies\.get\(\s*['\"][\w-]*(?:token|session|auth)", re.I)


_AUTH_HEADER = (r"(?:headers\s*\.\s*get\(\s*['\"](?:authorization|x-[\w-]*(?:secret|key|token))['\"]\s*\)"
                r"|headers\s*(?:\.\s*authorization\b|\[\s*['\"](?:authorization|x-[\w-]*(?:secret|key|token))"
                r"['\"]\s*\]))")
_HEADER_VAR = re.compile(r"\b(?:const|let|var)\s+(\w+)\s*(?::[^=\n]+)?=[^;\n]*" + _AUTH_HEADER, re.I)
_HEADER_CALL = re.compile(r"(?:if\s*\(\s*!?|=\s*(?:await\s+)?)(?:await\s+)?(?!createClient|String|Boolean)"
                          r"[A-Za-z_]\w*\(\s*(?:\w+\.)?" + _AUTH_HEADER, re.I)


def _header_guard(text: str) -> bool:
    """The handler reads a credential header, checks its value and can answer 401/403.

    Only testing that the header exists does not count: anyone can send one.
    """
    if not _DENY.search(text) and not re.search(r"\b40[13]\b", text):
        return False
    if _HEADER_CALL.search(text):
        return True
    names = {m.group(1) for m in _HEADER_VAR.finditer(text)}
    for n in list(names):
        names |= {m.group(1) for m in re.finditer(
            r"\b(?:const|let|var)\s+(\w+)\s*=[^;\n]*\b" + n + r"\b", text)}
    for n in names:
        if re.search(rf"\b{n}\s*[!=]==?\s*(?!null|undefined|['\"]{{2}})[\w`'\"]|"
                     rf"(?<!typeof )[\w)\]`'\"]\s*[!=]==?\s*{n}\b", text):
            return True
        if re.search(rf"\b(?!createClient|String|Boolean|log|error|warn|info|if|while)"
                     rf"[A-Za-z_]\w*\(\s*{n}\b\s*[,)]", text):
            return True
    return False


def _file_auth(ctx, rel: str) -> bool:
    texts = [ctx.project.files[rel].text]
    seen, frontier = {rel}, [rel]
    for _ in range(2):
        nxt = []
        for r in frontier:
            for dep in ctx.project.imports_of(r):
                if dep not in seen:
                    seen.add(dep)
                    nxt.append(dep)
                    texts.append(ctx.project.files[dep].text)
        frontier = nxt
    helpers = [h for h in ctx.opts.auth_helpers if re.fullmatch(r"[\w$.]+", h)]
    extra = re.compile(r"\b(?:" + "|".join(map(re.escape, helpers)) + r")\b") if helpers else None
    if any(_AUTH.search(t) or (extra and extra.search(t)) for t in texts):
        return True
    # The caller's JWT is forwarded to a client (RLS / an RPC decides) and the handler denies.
    own = texts[0]
    if _header_guard(own):
        return True
    return bool(_FORWARDED_JWT.search(own) and _DENY.search(own))


def _middleware(ctx):
    for rel in ("middleware.ts", "middleware.js", "src/middleware.ts", "src/middleware.js"):
        f = ctx.project.files.get(rel)
        if f and _MIDDLEWARE_AUTH.search(f.text):
            m = re.search(r"matcher\s*:\s*(\[[^\]]*\]|['\"][^'\"]+['\"])", f.text, re.S)
            if not m:
                return [re.compile(".*")]
            pats = re.findall(r"['\"]([^'\"]+)['\"]", m.group(1))
            out = []
            for p in pats:
                rx = re.sub(r":(\w+)\*", ".*", p)
                rx = re.sub(r":(\w+)\+", ".+", rx)
                rx = re.sub(r":(\w+)", "[^/]+", rx)
                try:
                    out.append(re.compile("^" + rx + "$"))
                except re.error:
                    out.append(re.compile(".*"))
            return out
    return []


def _route_url(rel: str) -> str:
    p = re.sub(r"^(src/)?(app|pages)", "", rel)
    p = re.sub(r"/route\.(t|j)sx?$|\.(t|j)sx?$", "", p)
    p = re.sub(r"/\([^)]*\)", "", p)           # route groups
    p = re.sub(r"\[\[?\.\.\.(\w+)\]?\]", "x/y", p)
    p = re.sub(r"\[(\w+)\]", "x", p)
    return p or "/"


# A job that replays stored events takes no event from the caller: it needs auth, not a signature.
_REPLAY_PATH = re.compile(r"(^|/)[^/]*(?:retry|replay|reprocess)[^/]*(/|\.)", re.I)
_WEBHOOK_PATH = re.compile(r"(^|/)[^/]*webhook[^/]*(/|\.)", re.I)
_PAYMENT_WORDS = re.compile(r"\b(?:stripe|paypal|lemon\s?squeezy|paddle|payment|checkout|invoice|"
                            r"purchase|paid)\b", re.I)
_PUBLIC_PATH = re.compile(r"(^|/)[^/]*(?:guest|sign-?up|register|pixel|track|unsubscribe|deauth|"
                          r"oauth|callback)[^/]*(/|\.)", re.I)
_OAUTH_EXCHANGE = re.compile(r"grant_type['\"]?\s*[:=,]\s*['\"]?authorization_code", re.I)
# used here, or handed to a helper that uses it
_DB_USE = re.compile(r"\w(?<!createClient)\(\s*(?:supabase|admin|db|client|service)\w*\s*,|"
                     r"\.\s*(?:from|rpc|table|collection|doc)\s*\(|\bauth\s*\.\s*admin\b|\.query\s*\(")


@register("AUTH-001")
def auth001(ctx):
    out = []
    mw = _middleware(ctx) if ctx.project.has("nextjs") else []
    for f in _selected_files(ctx, lambda r: r.endswith(JS_EXT + (".py",))):
        rel, text = f.rel, f.text
        if not ctx.project.is_server(rel) and not rel.endswith(".py"):
            continue
        if not _REPLAY_PATH.search(rel) and (_PAYMENT_EVENTS.search(text) or (
                _WEBHOOK_PATH.search(rel) and _PAYMENT_WORDS.search(text))):
            continue    # a payment webhook: PAY-001 checks its signature verification
        if re.search(r"(^|/)(tests?|__tests__|spec|e2e|scripts?|seed|migrations)/|\.(test|spec)\.",
                     rel):
            continue
        handlers: list[tuple[int, str]] = []
        if re.search(r"(^|/)(src/)?app/(.+/)?route\.(t|j)sx?$", rel):
            handlers = [(m.start(), m.group("m") or m.group("m2"))
                        for m in _NEXT_HANDLER.finditer(text)]
        elif re.search(r"(^|/)(src/)?pages/api/", rel) or re.match(r"^api/", rel) or \
                re.search(r"(^|/)netlify/functions/", rel):
            handlers = [(m.start(), "handler") for m in _DEFAULT_EXPORT.finditer(text)][:1] or \
                [(m.start(), m.group("m") or m.group("m2")) for m in _NEXT_HANDLER.finditer(text)]
        elif re.search(r"(^|/)supabase/functions/(?!_shared/)[^/]+/index\.(t|j)s$", rel):
            handlers = [(m.start(), "serve") for m in _SERVE.finditer(text)][:1]
        if re.match(r"""(?:\s|//[^\n]*\n|/\*.*?\*/)*['"]use server['"]""", text, re.S):
            handlers += [(m.start(), m.group("n") or m.group("n2"))
                         for m in _EXPORT_FN.finditer(text)]
        handlers += [(m.start(), m.group("n")) for m in _USE_SERVER_FN.finditer(text)]
        express = list(_EXPRESS_ROUTE.finditer(text))
        py = list(_PY_ROUTE.finditer(text)) if rel.endswith(".py") else []
        if not (handlers or express or py):
            continue
        admin = bool(_ADMIN.search(text))
        writes = bool(_WRITE.search(text))
        if not (admin or writes):
            continue
        if _file_auth(ctx, rel):
            continue
        if mw and re.search(r"(^|/)(src/)?(app|pages)/", rel):
            url = _route_url(rel)
            if any(rx.match(url) for rx in mw):
                continue
        public = bool(_PUBLIC_BY_DESIGN.search(text) or _PUBLIC_PATH.search(rel) or
                      _OAUTH_EXCHANGE.search(text))
        urgency = 5 if admin else 4
        # An admin client that this file never uses on data is a much weaker signal.
        confidence = None if (writes or _DB_USE.search(text)) else "low"
        what = "uses the admin/service-role client" if admin else "writes to the database"
        if public:
            urgency = 3
            what += ("; it looks public by design (sign-up, tracking, OAuth callback, "
                     "captcha or rate limit): check that this is intended")
        if re.search(r"(^|/)supabase/functions/", rel):
            what += (". verify_jwt alone is not enough: the public anon key is a valid JWT, "
                     "so check the user inside the function")
        for off, name in handlers:
            out.append(ctx.match(rel, off, f"handler {name}", urgency=urgency,
                                 confidence=confidence,
                                 note=f"{name} {what}"))
        for m in express:
            args = m.group("args")
            if re.search(r"auth|requireUser|ensure|passport|jwt|session|protect", args, re.I):
                continue
            out.append(ctx.match(rel, m.start(), f"{m.group('m')} {m.group('path')}",
                                 urgency=urgency,
                                 note=f"{m.group('m').upper()} {m.group('path')} {what}"))
        for m in py:
            out.append(ctx.match(rel, m.start(), m.group(0), urgency=urgency,
                                 note=f"route {what}"))
    return out


_CLIENT_ROLE = re.compile(
    r"\b(?:isAdmin|is_admin|isSuperAdmin|isStaff)\b|"
    r"\brole\s*[!=]==?\s*['\"](?:admin|superadmin|super_admin|owner|staff)['\"]|"
    r"['\"](?:admin|superadmin|super_admin)['\"]\s*[!=]==?\s*[\w.?]*role\b|"
    r"hasRole\(\s*['\"]admin['\"]\s*\)")
_STORAGE_ROLE = re.compile(
    r"(?:localStorage|sessionStorage)\s*\.\s*getItem\(\s*['\"](?:isAdmin|is_admin|admin|role|"
    r"userRole|user_role|isPro|plan)['\"]")
_SERVER_ROLE_SQL = re.compile(
    r"is_admin\s*\(|has_role\s*\(|is_staff\s*\(|user_roles|'admin'::|role\s*=\s*'admin'|"
    r"require_admin|app_metadata", re.I)
_SERVER_ROLE_CODE = re.compile(
    r"role\s*[!=]==?\s*['\"]admin|['\"]admin['\"]\s*[!=]==?|isAdmin|is_admin|requireAdmin|"
    r"user_roles|has_role|app_metadata", re.I)


_ROLE_RPC = re.compile(r"\.rpc\(\s*['\"](?:is_admin|is_staff|has_role|check_admin\w*)['\"]")


@register("AUTH-002")
def auth002(ctx):
    out = []
    server_enforced = any(
        (f.rel.endswith(".sql") and _SERVER_ROLE_SQL.search(f.text)) or
        (ctx.project.is_server(f.rel) and _SERVER_ROLE_CODE.search(f.text)) or
        _ROLE_RPC.search(f.text)
        for f in ctx.fs.files if f.rel.endswith(JS_EXT + (".sql", ".py")))
    weak: list[tuple[int, str, re.Match]] = []
    for f in _selected_files(ctx, lambda r: ctx.project.is_client(r)):
        rel, text = f.rel, f.text
        for m in _STORAGE_ROLE.finditer(text):
            out.append(ctx.match(rel, m.start(), m.group(0), urgency=5, confidence="high",
                                 variant="storage", note="role or plan read from browser storage"))
        if server_enforced:
            continue
        hits = list(_CLIENT_ROLE.finditer(text))
        if hits:
            weak.append((len(hits), rel, hits[0]))
    if weak:        # one fact about the project: report it once, where it shows most
        n, rel, m = max(weak, key=lambda w: (w[0], w[1]))
        more = f" and {len(weak) - 1} more file(s)" if len(weak) > 1 else ""
        out.append(ctx.match(rel, m.start(), m.group(0), urgency=4, confidence="medium",
                             note=f"admin check in browser code ({n} place(s) here{more}); "
                                  "no server-side role check found in the repo"))
    return out


# --- dependencies ---------------------------------------------------------------
@register("DEP-001")
def dep001(ctx):
    from pathlib import Path

    from .osv import OsvIndex, vkey

    out = []
    locks = [f for f in ctx.fs.files if is_lockfile(f.rel)]
    if not locks:
        if any(f.rel.endswith("bun.lockb") for f in ctx.fs.files) or \
                (ctx.fs.root / "bun.lockb").exists():
            ctx.notes.append("DEP-001: only bun.lockb (binary) found; run `bun install "
                             "--save-text-lockfile` to get a readable bun.lock.")
        return out
    db = ctx.opts.osv_db
    if not db or not Path(db).exists():
        ctx.notes.append("DEP-001 skipped: no local OSV database. Run `vigil code-check "
                         "update-db` once (downloads public OSV data); scans stay offline.")
        return out
    idx = OsvIndex(Path(db))
    try:
        age = idx.age_days()
        ecos = idx.ecosystems()
        note = f"OSV index built {age:.0f} day(s) ago" if age is not None else "OSV index"
        if age is not None and age > 7:
            note += " (older than 7 days: run `vigil code-check update-db`)"
        if idx.meta("kev") != "yes":
            note += "; no KEV data for enrichment"
        ctx.notes.append(note + ".")
        direct = ctx.project.direct_deps
        for f in locks:
            if f.rel not in ctx.fs.selected:
                continue
            seen = set()
            for p in parse_lock(f.rel, f.text):
                if p.ecosystem not in ecos or (p.name, p.version) in seen:
                    continue
                seen.add((p.name, p.version))
                advs = idx.query(p.ecosystem, p.name, p.version)
                if not advs:
                    continue
                is_direct = p.name in direct or p.ecosystem == "PyPI" and \
                    f.rel.rsplit("/", 1)[-1].startswith("requirements")
                sev_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}
                worst = max(advs, key=lambda a: sev_rank.get(a.severity, 0))
                if any(a.kev or a.malicious for a in advs) or \
                        (worst.severity == "CRITICAL" and is_direct):
                    urgency = 5
                elif worst.severity in ("HIGH", "CRITICAL") and is_direct:
                    urgency = 4
                else:
                    urgency = 3
                fixed = sorted({v for a in advs for v in a.fixed},
                               key=lambda v: vkey(p.ecosystem, v))
                ids = ", ".join(f"{a.id} ({a.severity.lower()}{', KEV' if a.kev else ''}"
                                f"{', malicious' if a.malicious else ''})" for a in advs[:6])
                more = f" and {len(advs) - 6} more" if len(advs) > 6 else ""
                fix = f"; fixed in {fixed[-1] if fixed else 'no fixed version yet'}"
                if fixed and len(fixed) > 1:
                    fix = f"; fixed in {fixed[0]} (all listed advisories fixed by {fixed[-1]})"
                out.append(ctx.match(
                    f.rel, p.offset, f"{p.name}@{p.version}", urgency=urgency,
                    confidence="high", symbol="",
                    title=f"Vulnerable dependency {p.name}@{p.version}"
                          + (" (malicious package)" if any(a.malicious for a in advs) else ""),
                    note=f"{p.name}@{p.version} ({'direct' if is_direct else 'transitive'}): "
                         f"{ids}{more}{fix}",
                    group=f"{p.name}@{p.version}"))
    finally:
        idx.close()
    return out


@register("VIG-001")
def vig001(ctx):
    return []        # produced by the engine while applying inline ignores


# --- second look at pattern hits -----------------------------------------------------
_FREE_AMOUNT = re.compile(r"top[-_ ]?up|wallet|donat|\btips?\b|add[-_ ]?(?:funds|credits)|"
                          r"pay[-_ ]what[-_ ]you", re.I)


@refiner("PAY-006")
def refine_pay006(project, rel, text, start, end):
    """A top-up or a donation is an amount the payer is meant to choose."""
    return (3, "low") if _FREE_AMOUNT.search(text) else (5, "high")


@refiner("AUTH-005")
def refine_auth005(project, rel, text, start, end):
    """Supabase checks the signature before the function runs when verify_jwt is on in config.toml."""
    m = re.match(r"(.*?supabase/)functions/([\w-]+)/", rel)
    cfg = project.files.get(m.group(1) + "config.toml") if m else None
    if cfg and re.search(r"\[functions\." + re.escape(m.group(2)) + r"\]\s*verify_jwt\s*=\s*true", cfg.text):
        return None
    return (5, "high")


_ESCAPES = re.compile(r"DOMPurify|sanitiz|purify|escape_?html|html_?escape|&lt;|\\u003c", re.I)
_SAFE_INTERPOLATION = re.compile(
    r"^\s*(?:process\.env\.\w+|import\.meta\.env\.\w+|[A-Z][A-Z0-9_]*|JSON\.stringify\([^)]*\))"
    r"\s*(?:(?:\|\||\?\?)\s*['\"][^'\"]*['\"]\s*)?$")


def _assigned(text: str, name: str) -> str | None:
    """The right-hand side of `const name = ...` when it is a literal or JSON.stringify."""
    m = re.search(rf"\b(?:const|let|var)\s+{re.escape(name)}\s*(?::[^=\n]+)?=\s*"
                  r"(`(?:[^`\\]|\\.)*`|'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\"|JSON\.stringify\()", text)
    return m.group(1) if m else None


def _constant(text: str, literal: str) -> bool:
    """A string literal whose interpolations, if any, are build constants or JSON."""
    if not literal.startswith("`"):
        return True
    for expr in re.findall(r"\$\{([^}]*)\}", literal):
        if _SAFE_INTERPOLATION.match(expr):
            continue
        name = expr.strip()
        value = _assigned(text, name) if re.fullmatch(r"\w+", name) else None
        if value is None or (value.startswith("`") and "${" in value):
            return False
    return True


def _definition(project, rel: str, text: str, fn: str) -> str | None:
    """Text of the file that defines `fn`: this one or one it imports."""
    rx = re.compile(rf"\bfunction\s+{re.escape(fn)}\b|\b(?:const|let|var)\s+{re.escape(fn)}\s*[:=]")
    if rx.search(text):
        return text
    for dep in project.imports_of(rel):
        if rx.search(project.files[dep].text):
            return project.files[dep].text
    return None


@refiner("XSS-001")
def refine_xss001(project, rel, text, start, end):
    expr = text[start:end].strip()
    if expr.startswith("`"):                     # inline script or style, maybe multi-line
        close = re.compile(r"`(?:[^`\\]|\\.)*`").match(text, text.index("`", start))
        return None if close and _constant(text, close.group(0)) else (4, "high")
    if re.match(r"(?:\w+\.)?\$?t\(\s*(['\"])[^'\"]*\1\s*\)", expr):
        return None                              # a translation string without variables
    ident = re.match(r"(\w+)\s*(?:\}|$)", expr)
    if ident:
        value = _assigned(text, ident.group(1))
        if value and not value.startswith("JSON") and _constant(text, value):
            return None
    call = re.match(r"(\w+)\s*\(", expr)
    if call:
        if re.search(r"json|seriali[sz]e", call.group(1), re.I):
            return None                          # JSON-LD through a serialiser
        body = _definition(project, rel, text, call.group(1))
        if body is not None:
            return None if _ESCAPES.search(body) else (4, "high")
    if re.search(r"\b\w*(?:comment|review|message|reply|bio|testimonial)\w*", expr, re.I):
        return (4, "high")                       # named like something a user wrote
    return (3, "medium")                         # where the HTML comes from is not visible
