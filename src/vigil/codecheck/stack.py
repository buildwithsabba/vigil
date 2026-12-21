"""What the project is built with, and which files run in the browser.

Rules only run for the stacks they declare, which is the biggest noise lever.
Client/server classification is per file and deliberately simple:

- server: `'use server'`, Next.js `app/**/route.*`, `pages/api/**`, `middleware.*`,
  Supabase Edge Functions, Vercel/Netlify functions (`api/**`, `netlify/functions/**`),
  `server/**`, `*.server.*`, files importing `server-only`, Python files.
- client: `'use client'`, everything under `src/` in a Vite/CRA project (unless it is
  a server file), Next.js `pages/**` (not api) and `components/**` files imported by a
  client file (one level of imports).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from .walker import FileSet, SourceFile

JS_EXT = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro")
CODE_EXT = JS_EXT + (".py",)

_DEP_STACKS = {
    "next": "nextjs", "vite": "vite", "react": "react", "react-scripts": "cra",
    "express": "express", "hono": "hono", "fastify": "fastify", "koa": "koa",
    "@supabase/supabase-js": "supabase", "@supabase/ssr": "supabase",
    "firebase": "firebase", "firebase-admin": "firebase",
    "stripe": "stripe", "@stripe/stripe-js": "stripe",
    "@lemonsqueezy/lemonsqueezy.js": "lemonsqueezy", "@paypal/checkout-server-sdk": "paypal",
    "@paypal/react-paypal-js": "paypal", "@paypal/paypal-js": "paypal",
    "@paddle/paddle-node-sdk": "paddle", "@paddle/paddle-js": "paddle",
    "vue": "vue", "svelte": "svelte", "@sveltejs/kit": "sveltekit", "astro": "astro",
    "nuxt": "nuxt", "expo": "expo", "svix": "svix", "jsonwebtoken": "jwt", "jose": "jwt",
    "@prisma/client": "prisma", "drizzle-orm": "drizzle", "mongoose": "mongo",
    "openai": "llm", "@anthropic-ai/sdk": "llm", "ai": "llm",
}
_PY_STACKS = {
    "fastapi": "fastapi", "flask": "flask", "django": "django", "stripe": "stripe",
    "pyjwt": "jwt", "python-jose": "jwt", "starlette": "fastapi",
}

USE_CLIENT = re.compile(r"""\A(?:\s|//[^\n]*\n|/\*.*?\*/)*['"]use client['"]""", re.S)
USE_SERVER = re.compile(r"""\A(?:\s|//[^\n]*\n|/\*.*?\*/)*['"]use server['"]""", re.S)
_IMPORT = re.compile(
    r"""(?:import\s+(?:[\w*{}\s,]+\s+from\s+)?|export\s+[\w*{}\s,]+\s+from\s+|require\(\s*|import\(\s*)['"]([^'"]+)['"]""")


@dataclass
class Project:
    stacks: set[str] = field(default_factory=set)
    client: set[str] = field(default_factory=set)
    server: set[str] = field(default_factory=set)
    direct_deps: set[str] = field(default_factory=set)
    files: dict[str, SourceFile] = field(default_factory=dict)

    def has(self, *names: str) -> bool:
        return any(n in self.stacks for n in names)

    def is_client(self, rel: str) -> bool:
        return rel in self.client

    def is_server(self, rel: str) -> bool:
        return rel in self.server

    # --- imports -----------------------------------------------------------
    def resolve_import(self, from_rel: str, spec: str) -> str | None:
        """Resolve a relative or `@/` / `~/` import to a file in the project."""
        if spec.startswith("."):
            base = PurePosixPath(from_rel).parent / spec
        elif spec.startswith(("@/", "~/")):
            rest = spec[2:]
            for root in ("src", "", "app"):
                hit = self._try(PurePosixPath(root) / rest if root else PurePosixPath(rest))
                if hit:
                    return hit
            return None
        else:
            return None
        return self._try(base)

    def _try(self, base: PurePosixPath) -> str | None:
        norm = _normpath(str(base))
        if norm is None:
            return None
        cands = [norm] + [norm + e for e in JS_EXT + (".py",)] + \
                [f"{norm}/index{e}" for e in JS_EXT]
        for c in cands:
            if c in self.files:
                return c
        return None

    def imports_of(self, rel: str) -> list[str]:
        f = self.files.get(rel)
        if f is None or not rel.endswith(JS_EXT):
            return []
        out = []
        for m in _IMPORT.finditer(f.text):
            hit = self.resolve_import(rel, m.group(1))
            if hit and hit != rel:
                out.append(hit)
        return out


def _normpath(p: str) -> str | None:
    parts: list[str] = []
    for seg in p.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if not parts:
                return None
            parts.pop()
        else:
            parts.append(seg)
    return "/".join(parts)


def _package_jsons(fs: FileSet) -> list[SourceFile]:
    return [f for f in fs.files if f.rel.endswith("package.json")
            and "node_modules/" not in f.rel]


def detect(fs: FileSet) -> Project:
    proj = Project(files=fs.by_rel())
    rels = list(proj.files)
    for pj in _package_jsons(fs):
        try:
            data = json.loads(pj.text)
        except ValueError:
            continue
        if not isinstance(data, dict):
            continue
        for section in ("dependencies", "devDependencies", "peerDependencies"):
            deps = data.get(section) or {}
            if not isinstance(deps, dict):
                continue
            for name in deps:
                if section == "dependencies" or section == "devDependencies":
                    proj.direct_deps.add(name)
                if name in _DEP_STACKS:
                    proj.stacks.add(_DEP_STACKS[name])
                if name.startswith("@supabase/"):
                    proj.stacks.add("supabase")
                if name.startswith("@paypal/"):
                    proj.stacks.add("paypal")
        proj.stacks.add("node")
    for f in fs.files:
        name = f.rel.rsplit("/", 1)[-1].lower()
        if name in ("requirements.txt", "pyproject.toml", "pipfile", "setup.py") or \
                (name.startswith("requirements") and name.endswith(".txt")):
            proj.stacks.add("python")
            low = f.text.lower()
            for dep, stack in _PY_STACKS.items():
                if re.search(rf"(?m)^[\s\"']*{re.escape(dep)}\b", low) or \
                        re.search(rf"[\"']{re.escape(dep)}[\s=<>~!\[\"']", low):
                    proj.stacks.add(stack)
    if any(r.startswith("supabase/") or "/supabase/" in r for r in rels):
        proj.stacks.add("supabase")
    if any(r.endswith(("firebase.json", "firestore.rules", "database.rules.json"))
           for r in rels):
        proj.stacks.add("firebase")
    if any(re.search(r"(^|/)next\.config\.(js|mjs|ts|cjs)$", r) for r in rels):
        proj.stacks.add("nextjs")
    if any(re.search(r"(^|/)vite\.config\.(js|mjs|ts|cjs|mts)$", r) for r in rels):
        proj.stacks.add("vite")
    if any(r.endswith(".sql") for r in rels):
        proj.stacks.add("sql")
    if any(r.endswith(".py") for r in rels):
        proj.stacks.add("python")
    if any(r.endswith(JS_EXT) for r in rels):
        proj.stacks.add("js")
    if any(r.startswith(".github/workflows/") for r in rels):
        proj.stacks.add("github-actions")
    _classify(proj)
    return proj


_SERVER_PATH = re.compile(
    r"(^|/)(app|src/app)/(.+/)?route\.(t|j)sx?$"
    r"|(^|/)(src/)?pages/api/"
    r"|(^|/)(src/)?middleware\.(t|j)s$"
    r"|(^|/)supabase/functions/"
    r"|(^|/)netlify/functions/"
    r"|(^|/)functions/(src/)?[^/]+\.(t|j)s$"
    r"|^api/"
    r"|(^|/)server/"
    r"|(^|/)src/server/"
    r"|\.server\.(t|j)sx?$"
    r"|(^|/)(src/)?lib/server/"
    r"|(^|/)(src/)?routes/.+\+(server|page\.server|layout\.server)\.(t|j)s$"
)
_CLIENT_ROOTS = re.compile(r"^(src|app|components|pages|lib|hooks|public)/")


def _classify(proj: Project) -> None:
    spa = proj.has("vite", "cra") and not proj.has("nextjs")
    for rel, f in proj.files.items():
        if rel.endswith(".py"):
            proj.server.add(rel)
            continue
        if not rel.endswith(JS_EXT) and not rel.endswith(".html"):
            continue
        head = f.text[:2000]
        if rel.endswith(JS_EXT) and USE_CLIENT.match(head):
            proj.client.add(rel)
            continue
        if (rel.endswith(JS_EXT) and USE_SERVER.match(head)) or _SERVER_PATH.search(rel) \
                or re.search(r"""import\s+['"]server-only['"]""", head):
            proj.server.add(rel)
            continue
        if spa and (rel.startswith("src/") or rel == "index.html"):
            proj.client.add(rel)
            continue
        if proj.has("nextjs") and re.match(r"^(src/)?pages/", rel):
            proj.client.add(rel)   # rendered on both sides; the bundle ships to browsers
            continue
        if proj.has("nextjs") and re.match(r"^(src/)?app/", rel):
            proj.server.add(rel)   # server component unless 'use client' (handled above)
            continue
        if proj.has("vue", "svelte", "nuxt", "sveltekit") and \
                rel.endswith((".vue", ".svelte")):
            proj.client.add(rel)
    # One level of imports: a module imported by a client file ships to the browser too.
    for rel in list(proj.client):
        for dep in proj.imports_of(rel):
            if dep not in proj.server and not dep.endswith(".py"):
                proj.client.add(dep)
