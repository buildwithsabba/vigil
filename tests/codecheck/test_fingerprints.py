"""Fingerprints follow the code, not the line number."""

from vigil.codecheck import Options, check

from .helpers import git

CODE = ("export async function POST(req: Request) {\n"
        "  const body = await req.json();\n"
        "  const s = await stripe.checkout.sessions.create({ line_items: [{ price_data: {\n"
        "    currency: 'eur', unit_amount: body.amount, product_data: { name: 'x' } },\n"
        "    quantity: 1 }], mode: 'payment' });\n"
        "  return Response.json({ url: s.url });\n}\n")


def _fps(root):
    return {cf.finding.fingerprint: cf for cf in check(root, Options()).findings}


def test_fingerprint_survives_line_shifts(tmp_path):
    p = tmp_path / "app" / "api" / "checkout" / "route.ts"
    p.parent.mkdir(parents=True)
    p.write_text(CODE)
    before = _fps(tmp_path)
    assert before
    p.write_text("// a comment\n\nimport Stripe from 'stripe';\n\n" + CODE)
    after = _fps(tmp_path)
    assert set(before) == set(after)
    fp = next(iter(after))
    assert after[fp].lead.line == before[fp].lead.line + 4


def test_fingerprint_changes_with_the_code(tmp_path):
    p = tmp_path / "app" / "api" / "checkout" / "route.ts"
    p.parent.mkdir(parents=True)
    p.write_text(CODE)
    before = set(_fps(tmp_path))
    p.write_text(CODE.replace("body.amount", "body.total"))
    assert set(_fps(tmp_path)) != before


def test_key_format(tmp_path):
    p = tmp_path / "app" / "api" / "checkout" / "route.ts"
    p.parent.mkdir(parents=True)
    p.write_text(CODE)
    git(tmp_path, "init", "-q")
    (cf,) = check(tmp_path, Options()).findings
    rule, path, anchor = cf.finding.key.split(":")
    assert (rule, path) == ("PAY-006", "app/api/checkout/route.ts")
    assert len(anchor) == 12 and anchor == cf.anchor
    assert cf.finding.source == "code-check"
    assert "Confidence: high." in cf.finding.detail and "Rule urgency: 5." in cf.finding.detail
