"""Inline `vigil-ignore RULE: reason` hides a match only when it gives a reason."""

from vigil.codecheck import Options, check

LINE = "export const Html = ({ v }) => <div dangerouslySetInnerHTML={{ __html: v }} />;\n"


def _ids(tmp_path, text):
    p = tmp_path / "src" / "Html.tsx"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    res = check(tmp_path, Options(gate_stacks=False))
    return sorted(cf.rule.id for cf in res.findings), res


def test_ignore_with_reason_is_honoured(tmp_path):
    ids, res = _ids(tmp_path, "// vigil-ignore XSS-001: v is sanitised by the CMS\n" + LINE)
    assert ids == [] and res.ignored == 1


def test_ignore_on_same_line(tmp_path):
    ids, _ = _ids(tmp_path, LINE.rstrip("\n") + "  // vigil-ignore XSS-001: static markup\n")
    assert ids == []


def test_ignore_without_reason_is_not_honoured(tmp_path):
    ids, _ = _ids(tmp_path, "// vigil-ignore XSS-001\n" + LINE)
    assert ids == ["VIG-001", "XSS-001"]


def test_ignore_other_rule_does_not_hide(tmp_path):
    ids, _ = _ids(tmp_path, "// vigil-ignore PAY-001: not a webhook\n" + LINE)
    assert ids == ["XSS-001"]
