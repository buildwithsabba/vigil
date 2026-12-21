"""OSV index and versions, lockfile parsers, the SQL migration model, the file walker."""

import json

import httpx
import respx
from typer.testing import CliRunner

from vigil.cli import app
from vigil.codecheck import Options, check
from vigil.codecheck import lockfiles, sql_migrations as sqlm
from vigil.codecheck.osv import KEV_URL, OSV_URL, OsvIndex, affected, pep440_key, semver_key
from vigil.codecheck.walker import collect

from .helpers import git, osv_zip


def test_version_ordering():
    assert semver_key("1.2.3-rc.1") < semver_key("1.2.3") < semver_key("1.10.0")
    assert pep440_key("2.0.0a1") < pep440_key("2.0.0rc1") < pep440_key("2.0.0") \
        < pep440_key("2.0.0.post1")
    rng = [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]
    assert affected("npm", "4.17.20", rng, []) and not affected("npm", "4.17.21", rng, [])


def test_lockfile_parsers():
    npm = lockfiles.parse("package-lock.json", json.dumps(
        {"lockfileVersion": 3, "packages": {"": {}, "node_modules/a": {"version": "1.0.0"},
                                            "node_modules/@s/b": {"version": "2.0.0"}}}))
    assert {(p.name, p.version) for p in npm} == {("a", "1.0.0"), ("@s/b", "2.0.0")}
    yarn = lockfiles.parse("yarn.lock", '"lodash@^4.17.0":\n  version "4.17.20"\n')
    assert [(p.name, p.version) for p in yarn] == [("lodash", "4.17.20")]
    pnpm = lockfiles.parse("pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages:\n"
                                             "  lodash@4.17.20:\n    resolution: {}\n")
    assert [(p.name, p.version) for p in pnpm] == [("lodash", "4.17.20")]
    req = lockfiles.parse("requirements.txt", "Django==4.2.0\nrequests>=2\n")
    assert [(p.ecosystem, p.name, p.version) for p in req] == [("PyPI", "django", "4.2.0")]
    poetry = lockfiles.parse("poetry.lock", '[[package]]\nname = "PyJWT"\nversion = "2.3.0"\n')
    assert [(p.name, p.version) for p in poetry] == [("pyjwt", "2.3.0")]


def test_update_db_downloads_only_public_data(tmp_path):
    zip_bytes = osv_zip([{"ecosystem": "npm", "name": "lodash", "id": "GHSA-x",
                          "fixed": "4.17.21", "aliases": ["CVE-2020-0001"]}])
    with respx.mock(assert_all_called=True) as mock:
        mock.get(OSV_URL.format(eco="npm")).mock(return_value=httpx.Response(200,
                                                                             content=zip_bytes))
        mock.get(KEV_URL).mock(return_value=httpx.Response(
            200, json={"vulnerabilities": [{"cveID": "CVE-2020-0001"}]}))
        db = tmp_path / "osv.db"
        r = CliRunner().invoke(app, ["code-check", "update-db", "--ecosystems", "npm",
                                     "--db", str(db), "-c", str(tmp_path / "none.yaml")])
        assert r.exit_code == 0, r.output
        for call in mock.calls:            # no request carries anything about the user's code
            assert call.request.method == "GET" and not call.request.content
    idx = OsvIndex(db)
    (adv,) = idx.query("npm", "lodash", "4.17.20")
    assert adv.id == "GHSA-x" and adv.kev
    root = tmp_path / "app"
    root.mkdir()
    (root / "package.json").write_text('{"dependencies": {"lodash": "4.17.20"}}')
    (root / "package-lock.json").write_text(json.dumps(
        {"lockfileVersion": 3, "packages": {"": {"dependencies": {"lodash": "4.17.20"}},
                                            "node_modules/lodash": {"version": "4.17.20"}}}))
    (cf,) = check(root, Options(osv_db=db)).findings
    assert cf.rule.id == "DEP-001" and cf.urgency == 5      # KEV-listed: act today


def test_update_db_rejects_unknown_ecosystem(tmp_path):
    r = CliRunner().invoke(app, ["code-check", "update-db", "--ecosystems", "cargo",
                                 "--db", str(tmp_path / "x.db")])
    assert r.exit_code == 2


def test_rls_enabled_later_and_superseded_functions():
    files = {
        "supabase/migrations/001.sql":
            "create table public.notes (id int);\n"
            "create function public.h() returns trigger as $$ begin\n"
            "  insert into p values (new.raw_user_meta_data ->> 'role'); end; $$ language plpgsql;\n",
        "supabase/migrations/002.sql":
            "alter table public.notes enable row level security;\n"
            "create or replace function public.h() returns trigger as $$ begin\n"
            "  insert into p values ('user'); end; $$ language plpgsql;\n",
    }
    model = sqlm.build(files, "")
    assert model.tables[("public", "notes")].rls
    spans = sqlm.superseded(files)
    assert list(spans) == ["supabase/migrations/001.sql"]


def test_superseded_function_is_not_reported(tmp_path):
    mig = tmp_path / "supabase" / "migrations"
    mig.mkdir(parents=True)
    (mig / "001.sql").write_text(
        "create function public.h() returns trigger as $$ begin\n"
        "  insert into p(role) values (new.raw_user_meta_data ->> 'role'); return new;\n"
        "end; $$ language plpgsql;\n")
    assert [cf.rule.id for cf in check(tmp_path, Options()).findings] == ["AUTH-003"]
    (mig / "002.sql").write_text(
        "create or replace function public.h() returns trigger as $$ begin\n"
        "  insert into p(role) values ('user'); return new; end; $$ language plpgsql;\n")
    assert check(tmp_path, Options()).findings == []


def test_walker_respects_gitignore_vigilignore_and_excludes(tmp_path):
    (tmp_path / ".gitignore").write_text("secret-dir/\n")
    (tmp_path / ".vigilignore").write_text("vendor/**\n")
    for rel in ("src/a.ts", "secret-dir/b.ts", "vendor/c.ts", "node_modules/d/e.js",
                "gen/f.ts", "dist/app.min.js"):
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("export const x = 1;\n")
    git(tmp_path, "init", "-q")
    fs = collect(tmp_path, exclude=["gen/**"])
    assert sorted(f.rel for f in fs.files if f.rel.endswith((".ts", ".js"))) == ["src/a.ts"]
