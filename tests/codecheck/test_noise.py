"""False positives seen on real projects stay quiet, and the real bug next to each one is kept."""

from __future__ import annotations

import pytest

from vigil.codecheck.engine import Options, check

from .helpers import git

PKG = {"package.json": '{"dependencies": {"vite": "5", "react": "18", "stripe": "1", '
                       '"@supabase/supabase-js": "2"}}'}
FN = "supabase/functions/{}/index.ts"
ADMIN = "const db = createClient(url, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);\n"


def run(tmp_path, files, rule):
    for rel, text in {**PKG, **files}.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return check(tmp_path, Options(rules=[rule])).findings


def handler(guard: str) -> str:
    return ("Deno.serve(async (req) => {\n" + guard + ADMIN +
            "await db.from('orders').delete().eq('id', 1);\nreturn new Response('ok');\n});\n")


@pytest.mark.parametrize("guard,found", [
    ("", True),
    # only checks that the header is there: anyone can send one
    ("const h = req.headers.get('Authorization');\n"
     "if (!h) return new Response('no', { status: 401 });\n", True),
    ("const h = req.headers.get('Authorization');\n"
     "if (h === null) return new Response('no', { status: 401 });\n", True),
    ("if (!isService(req.headers.get('Authorization'), key)) "
     "return new Response('no', { status: 403 });\n", False),
    ("const h = req.headers.get('Authorization') ?? '';\nconst t = h.replace('Bearer ', '');\n"
     "if (t !== key) return new Response('no', { status: 401 });\n", False),
    # a token the caller can make up is not a guard
    ("const { token } = await req.json();\nconst [who] = atob(token).split(':');\n"
     "if (who !== 'admin') return new Response('no', { status: 401 });\n", True),
])
def test_auth001_header_guard(tmp_path, guard, found):
    assert bool(run(tmp_path, {FN.format("job"): handler(guard)}, "AUTH-001")) is found


def test_auth001_public_paths_are_low_urgency(tmp_path):
    (f,) = run(tmp_path, {FN.format("create-guest-booking"): handler("")}, "AUTH-001")
    assert f.urgency == 3


@pytest.mark.parametrize("expr,extra,expected", [
    ("serialiseJsonLd(schema)", {}, None),
    ("t('terms.body')", {}, None),
    ("md(text)", {"src/lib/md.ts": "export function md(s) { return s.replace(/</g, '&lt;'); }"}, None),
    ("md(text)", {"src/lib/md.ts": "export function md(s) { return s.replace(/\\n/g, '<br>'); }"}, 4),
    ("post.content", {}, 3),
])
def test_xss001_looks_at_the_source(tmp_path, expr, extra, expected):
    page = ("import { md } from './lib/md';\nexport const P = ({ text }) => "
            "<div dangerouslySetInnerHTML={{ __html: " + expr + " }} />;\n")
    found = run(tmp_path, {"src/P.tsx": page, **extra}, "XSS-001")
    assert [f.urgency for f in found] == ([] if expected is None else [expected])


@pytest.mark.parametrize("body,found", [
    ("`window.x = ${JSON.stringify(v)}`", False), ("`window.x = '${props.name}'`", True)])
def test_xss001_inline_scripts(tmp_path, body, found):
    page = "export const P = (props) => <script dangerouslySetInnerHTML={{ __html: " + body + " }} />;\n"
    assert bool(run(tmp_path, {"src/P.tsx": page}, "XSS-001")) is found


MIG = "supabase/migrations/{}.sql"
TABLE = "create table public.{0} (id int);\nalter table public.{0} enable row level security;\n"


@pytest.mark.parametrize("table,policy,urgency", [
    ("products", "for select using (true)", None),
    ("post_likes", "for select using (true)", None),
    ("waitlist", "for insert with check (true)", None),
    ("admin_users", "for select using (true)", 4),
    ("invite_codes", "for select using (true)", 4),
    ("wallets", "for insert with check (true)", 3),
    ("products", "for update using (true)", 5),
    ("waitlist", "for all using (true)", 5),
])
def test_supa002_urgency_follows_the_data(tmp_path, table, policy, urgency):
    sql = TABLE.format(table) + f'create policy "anyone can" on public.{table} {policy};\n'
    found = run(tmp_path, {MIG.format("1"): sql}, "SUPA-002")
    assert [f.urgency for f in found] == ([] if urgency is None else [urgency])


def test_supa002_reports_a_rewritten_policy_once(tmp_path):
    pol = 'create policy "p" on public.orders for update using (true);\n'
    found = run(tmp_path, {MIG.format("1"): TABLE.format("orders") + pol, MIG.format("2"): pol},
                "SUPA-002")
    assert [f.path for f in found] == [MIG.format("2")]


def test_supa001_ignores_tests_docs_and_mysql(tmp_path):
    t = "create table public.orders (id int);\n"
    assert not run(tmp_path, {"supabase/tests/a.sql": t, "docs/b.sql": t,
                              "db/c.sql": "create table orders (id int auto_increment);\n"}, "SUPA-001")
    assert run(tmp_path, {MIG.format("1"): t}, "SUPA-001")


def test_supa003_comment_and_server_env(tmp_path):
    files = {"src/a.ts": "// inserted with the service_role_key\nexport const a = 1;\n",
             "src/b.ts": "export const k = process.env.SUPABASE_SERVICE_ROLE_KEY;\n",
             "src/c.ts": "export const k = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY;\n"}
    got = {f.path: f.urgency for f in run(tmp_path, files, "SUPA-003")}
    assert got == {"src/b.ts": 3, "src/c.ts": 5}


HOOK = "Deno.serve(async (req) => {\nconst body = await req.json();\n{}await paid(body);\n});\n"


@pytest.mark.parametrize("check_line,found", [
    ("", True),
    # reading the header and the secret is not verifying them
    ("const sig = req.headers.get('chapa-signature');\n", True),
    ("const r = await fetch(`https://api.pay.example/v1/payments/${body.id}`, auth);\n", False),
])
def test_pay001_refetch_counts_as_verification(tmp_path, check_line, found):
    src = HOOK.replace("{}", check_line) + "// payment\n"
    assert bool(run(tmp_path, {FN.format("pay-webhook"): src}, "PAY-001")) is found


def test_replayed_events_need_auth_not_a_signature(tmp_path):
    src = handler("if (type === 'checkout.session.completed') await grant();\n")
    files = {FN.format("retry-webhook"): src}
    assert not run(tmp_path, files, "PAY-001")
    assert run(tmp_path, files, "AUTH-001")


@pytest.mark.parametrize("word,found", [("wallet_deposit", False), ("order", True)])
def test_pay006_free_amounts(tmp_path, word, found):
    src = ("Deno.serve(async (req) => {\nconst { amount } = await req.json();\n"
           f"await stripe.paymentIntents.create({{ amount: amount, metadata: {{ type: '{word}' }} }});\n}});\n")
    assert bool(run(tmp_path, {FN.format("pay"): src}, "PAY-006")) is found


def test_auth001_signed_lovable_webhook_and_client_given_to_a_helper(tmp_path):
    signed = handler("const { payload } = await verifyWebhookRequest({ req, secret });\n")
    # no query here, but the helper gets the admin client: it must stay visible by default
    helper = ("Deno.serve(async (req) => {\nconst body = await req.json();\n" + ADMIN.replace("db", "supabase") +
              "await queueEmail(supabase, body);\n});\n")
    found = run(tmp_path, {FN.format("suppress"): signed, FN.format("send-email"): helper}, "AUTH-001")
    assert [(f.path, f.confidence) for f in found] == [(FN.format("send-email"), "medium")]


def test_auth001_admin_client_never_used_is_low_confidence(tmp_path):
    src = ("Deno.serve(async (req) => {\nconst supabase = createClient(supabaseUrl, "
           "Deno.env.get('SUPABASE_SERVICE_ROLE_KEY'));\nreturn new Response('ok');\n});\n")
    assert run(tmp_path, {FN.format("idle"): src}, "AUTH-001") == []      # hidden by default


@pytest.mark.parametrize("jwt,found", [("true", False), ("false", True)])
def test_auth005_signature_checked_by_supabase(tmp_path, jwt, found):
    src = ("const claims = JSON.parse(atob(token.split('.')[1]));\n"
           "if (claims.role !== 'service_role') throw new Error('no');\n")
    files = {FN.format("queue"): src,
             "supabase/config.toml": f"[functions.other]\nverify_jwt = true\n[functions.queue]\n  verify_jwt = {jwt}\n"}
    assert bool(run(tmp_path, files, "AUTH-005")) is found


@pytest.mark.parametrize("extra,found", [
    ("SUPABASE_PUBLISHABLE_KEY=abc\n", False), ("SUPABASE_SERVICE_ROLE_KEY=abc\n", True)])
def test_sec003_public_values_only(tmp_path, extra, found):
    env = "VITE_SUPABASE_URL=https://x.supabase.co\nSUPABASE_URL=https://x.supabase.co\n" + extra
    git(tmp_path, "init", "-q")
    assert bool([f for f in run(tmp_path, {".env": env}, "SEC-003") if f.confidence != "low"]) is found
