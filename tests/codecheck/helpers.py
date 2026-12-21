"""Test helpers: secrets built at run time from split strings, and example materialisation.

No real-looking secret is ever committed: every token below is assembled from pieces here,
so the repository never contains the whole string.
"""

from __future__ import annotations

import json
import subprocess
import zipfile
from pathlib import Path

from vigil.codecheck.osv import build_index


def _j(*parts: str) -> str:
    return "".join(parts)


# Assembled at import time; never written to the repo whole.
SECRETS = {
    "stripe_live": _j("sk_", "live_", "51H", "q7Rz", "K3fT9pW2", "xYb6Lm4N", "8vC1dE0aGh", "Jk5PqRsTuV"),
    "stripe_test": _j("sk_", "test_", "51H", "q7Rz", "K3fT9pW2", "xYb6Lm4N", "8vC1dE0aGh", "Jk5PqRsTuV"),
    "github_pat": _j("gh", "p_", "R4nd0m", "Str1ng", "Th4tL00ks", "L1keAT0k3n", "01234"),
    "openai": _j("sk-", "proj-", "Qw3rTy", "Uio9Pas", "Dfg8Hjk", "Lzx7Cvb", "Nm6Qwe", "Rty5Uio", "Pas4Dfg"),
    "anthropic": _j("sk-ant-", "api03-", "Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2Rr1Qq0Pp", "Oo9Nn8Mm7Ll6Kk5Jj4Ii3Hh2Gg1Ff0Ee",
                    "Dd9Cc8Bb7Aa6Zz5Yy4Xx3Ww2Vv1Uu0", "TtSsRr"),
}


def service_role_jwt() -> str:
    import base64

    def b64(d: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return ".".join([b64({"alg": "HS256", "typ": "JWT"}),
                     b64({"iss": "supabase", "ref": "abcdefghijklmnop", "role": "service_" + "role",
                          "iat": 1700000000, "exp": 2000000000}),
                     "Sg" + "nAtUrE" + "x" * 3 + "Qq9Ww8Ee7Rr6Tt5Yy4Uu3Ii2Oo1Pp0"])


def fill(text: str) -> str:
    for k, v in SECRETS.items():
        text = text.replace("{{" + k + "}}", v)
    return text.replace("{{service_role_jwt}}", service_role_jwt())


def osv_zip(records: list[dict]) -> bytes:
    import io
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for r in records:
            rec = {"id": r["id"], "summary": r.get("summary", "test advisory"),
                   "aliases": r.get("aliases", []),
                   "database_specific": {"severity": r.get("severity", "HIGH")},
                   "affected": [{"package": {"ecosystem": r["ecosystem"], "name": r["name"]},
                                 "ranges": [{"type": "SEMVER" if r["ecosystem"] == "npm" else "ECOSYSTEM",
                                             "events": [{"introduced": r.get("introduced", "0")},
                                                        {"fixed": str(r["fixed"])}]}]}]}
            zf.writestr(f"{r['id']}.json", json.dumps(rec))
    return buf.getvalue()


def make_osv_db(path: Path, records: list[dict], kev: set[str] | None = None) -> Path:
    zips: dict[str, bytes] = {}
    for eco in sorted({r["ecosystem"] for r in records}):
        zips[eco] = osv_zip([r for r in records if r["ecosystem"] == eco])
    build_index(path, zips, kev)
    return path


def git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True,
                   env={"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
                        "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid",
                        "HOME": str(root), "PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin"})


def materialise(example: dict, root: Path) -> Path | None:
    """Write one rule example to `root`. Returns the OSV db path when the example needs one."""
    files = example.get("files") or {example["path"]: example["code"]}
    for rel, code in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(fill(code))
    if example.get("git"):
        git(root, "init", "-q")
        git(root, "add", "-A")
        git(root, "commit", "-q", "-m", "fixture")
    if example.get("osv"):
        return make_osv_db(root.parent / (root.name + "-osv.db"), example["osv"])
    return None


FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "code_check"
_RENAME = {"env.local.template": ".env.local", "env.template": ".env"}


def copy_fixture(name: str, dest: Path, use_git: bool = True) -> Path:
    """Copy a fixture app to `dest`, filling secret placeholders at run time.

    `env*.template` files become the dotenv files they stand for, so the repository holds
    no dotenv file and no whole secret.
    """
    src = FIXTURES / name
    root = dest / name
    for p in sorted(src.rglob("*")):
        if p.is_dir() or "__pycache__" in p.parts:
            continue
        rel = p.relative_to(src)
        rel = rel.with_name(_RENAME.get(rel.name, rel.name))
        out = root / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(fill(p.read_text()))
    if use_git:
        git(root, "init", "-q")
        git(root, "add", "-A")
        git(root, "commit", "-q", "-m", "fixture")
    return root


FIXTURE_OSV = [
    {"ecosystem": "npm", "name": "lodash", "id": "GHSA-test-lodash", "fixed": "4.17.21",
     "severity": "HIGH"},
    {"ecosystem": "PyPI", "name": "pyjwt", "id": "GHSA-test-pyjwt", "fixed": "2.4.0",
     "severity": "HIGH"},
]
