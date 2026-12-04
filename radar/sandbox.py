"""Builds a downloadable "sandbox kit" for an AI-package advisory:

  README.md                advisory details, affected/fixed versions, references, lab steps
  patch.diff               the upstream fix (when the advisory links a GitHub commit/PR)
  docker-compose.yml       vulnerable + fixed containers, offline at runtime, hardened
  vulnerable/Dockerfile    pinned to the last vulnerable release
  fixed/Dockerfile         pinned to the first patched release
  lab/explore.py|js        prints installed version + source of the vulnerable functions

The kit contains no exploit code: it gives you both versions side by side, isolated,
so you can read the code, diff it, and write your own tests in a lab you control.
"""
import io
import json
import re
import textwrap
import zipfile
from pathlib import Path

import requests
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from . import config

COMMIT_RE = re.compile(r"https://github\.com/([\w.-]+)/([\w.-]+)/(commit|pull)/([0-9a-f]{7,40}|\d+)", re.I)
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9@/._-]{1,214}$")
SAFE_VER_RE = re.compile(r"^[A-Za-z0-9._+-]{1,64}$")


def find_cves(text):
    return sorted({m.upper() for m in CVE_RE.findall(text or "")})


def range_to_spec(rng):
    """GitHub ranges look like '>= 0.1.0, < 0.2.5' or '<= 1.0' or '= 1.2.3'."""
    parts = []
    for clause in (rng or "").split(","):
        clause = clause.strip().replace(" ", "")
        if not clause:
            continue
        if clause.startswith("=") and not clause.startswith("=="):
            clause = "=" + clause
        elif re.match(r"^\d", clause):
            clause = "==" + clause
        parts.append(clause)
    try:
        return SpecifierSet(",".join(parts))
    except InvalidSpecifier:
        return None


def registry_versions(ecosystem, package, session=None):
    s = session or requests
    try:
        if ecosystem == "pip":
            r = s.get(f"https://pypi.org/pypi/{package}/json", timeout=20)
            r.raise_for_status()
            return [v for v, files in r.json().get("releases", {}).items() if files]
        if ecosystem == "npm":
            r = s.get(f"https://registry.npmjs.org/{package.replace('/', '%2F')}", timeout=20,
                      headers={"Accept": "application/vnd.npm.install-v1+json"})
            r.raise_for_status()
            return list(r.json().get("versions", {}).keys())
    except Exception:
        return []
    return []


def last_vulnerable(versions, rng):
    spec = range_to_spec(rng)
    if spec is None:
        return None
    good = []
    for v in versions:
        try:
            pv = Version(v)
        except InvalidVersion:
            continue
        if not pv.is_prerelease and pv in spec:
            good.append(pv)
    return str(max(good)) if good else None


def fetch_patch(references, session=None, limit=400_000):
    s = session or requests
    diffs = []
    for ref in references or []:
        m = COMMIT_RE.match(ref)
        if not m:
            continue
        owner, repo, kind, ident = m.groups()
        url = f"https://github.com/{owner}/{repo}/{kind}/{ident}.diff"
        try:
            r = s.get(url, timeout=25, headers={"User-Agent": config.USER_AGENT})
            if r.ok and r.text.startswith("diff"):
                diffs.append(f"# Source: {ref}\n{r.text[:limit]}")
        except Exception:
            continue
        if len(diffs) >= 3:
            break
    return "\n\n".join(diffs)


COMPOSE = """\
# Both containers are built WITH network (to install packages) but RUN WITHOUT network.
# Run:  docker compose build   then   docker compose run --rm vulnerable
services:
  vulnerable:
    build: ./vulnerable
    network_mode: "none"
    read_only: true
    tmpfs: ["/tmp"]
    cap_drop: ["ALL"]
    security_opt: ["no-new-privileges:true"]
    mem_limit: 2g
    pids_limit: 256
    volumes: ["./lab:/lab:ro", "./patch.diff:/lab/patch.diff:ro"]
  fixed:
    build: ./fixed
    network_mode: "none"
    read_only: true
    tmpfs: ["/tmp"]
    cap_drop: ["ALL"]
    security_opt: ["no-new-privileges:true"]
    mem_limit: 2g
    pids_limit: 256
    volumes: ["./lab:/lab:ro", "./patch.diff:/lab/patch.diff:ro"]
"""

PY_DOCKERFILE = """\
FROM python:3.12-slim
RUN useradd -m lab
RUN pip install --no-cache-dir "{install}"
USER lab
WORKDIR /lab
ENV PKG="{package}" FUNCS='{funcs}'
CMD ["python", "/lab/explore.py"]
"""

NODE_DOCKERFILE = """\
FROM node:22-slim
WORKDIR /app
RUN npm init -y >/dev/null && npm install --ignore-scripts "{install}"
USER node
ENV PKG="{package}" NODE_PATH=/app/node_modules
CMD ["node", "/lab/explore.js"]
"""

EXPLORE_PY = '''\
"""Prints the installed version and the source of the functions named in the advisory."""
import importlib, importlib.metadata as md, inspect, json, os

pkg = os.environ["PKG"]
try:
    print(f"{pkg} version: {md.version(pkg)}")
except md.PackageNotFoundError:
    print(f"{pkg}: not found")
funcs = json.loads(os.environ.get("FUNCS") or "[]")
if not funcs:
    print("Advisory lists no specific functions. Browse the source with:")
    print("  python -c \\"import site; print(site.getsitepackages())\\"")
for dotted in funcs:
    mod_name, _, attr = dotted.rpartition(".")
    print("\\n" + "=" * 70 + f"\\n{dotted}\\n" + "=" * 70)
    try:
        obj = getattr(importlib.import_module(mod_name), attr)
        print(inspect.getsource(obj))
    except Exception as exc:
        print(f"could not load: {exc}")
'''

EXPLORE_JS = '''\
// Prints the installed version and where the package source lives.
const path = require("path");
const pkg = process.env.PKG;
try {
  const meta = require(path.join(process.env.NODE_PATH, pkg, "package.json"));
  console.log(`${pkg} version: ${meta.version}`);
  console.log(`source: ${path.join(process.env.NODE_PATH, pkg)}`);
} catch (e) { console.log(`${pkg}: not found (${e.message})`); }
'''


def build_readme(item, v, vuln_ver, fixed_ver, has_patch, supported):
    ex = item.get("extra") or {}
    refs = "\n".join(f"- {r}" for r in ex.get("references", [])) or "- (none listed)"
    cwes = ", ".join(ex.get("cwes") or []) or "n/a"
    lab = textwrap.dedent(f"""\
        ## Run the lab
        Requires Docker. Everything runs on your own machine.

        ```bash
        docker compose build                 # downloads both versions (needs internet once)
        docker compose run --rm vulnerable   # offline container with {v['package']} {vuln_ver or v['vulnerable_range']}
        docker compose run --rm fixed        # offline container with {v['package']} {fixed_ver or 'patched'}
        docker compose run --rm vulnerable bash   # (python kits) poke around the installed source
        ```
        Then compare the two versions with `patch.diff`, and write your own unit tests
        that show the behaviour difference.
        """) if supported else (
        "## Lab\nAutomatic containers are only generated for pip and npm packages. "
        "Use `patch.diff` and the references to study the fix.\n")
    return f"""# Sandbox kit — {ex.get('ghsa_id') or ''} {ex.get('cve_id') or ''}

**{item['title']}**

| | |
|---|---|
| Package | `{v['package']}` ({v['ecosystem']}) |
| Vulnerable range | `{v['vulnerable_range']}` |
| Pinned vulnerable version | `{vuln_ver or 'resolved at build time from range'}` |
| First patched version | `{fixed_ver or 'none yet — no fix released'}` |
| Severity | {ex.get('severity_label') or ''} (CVSS {ex.get('cvss') or 'n/a'}) |
| CWE | {cwes} |
| Vulnerable functions | {', '.join(v.get('vulnerable_functions') or []) or 'not specified'} |
| Patch diff included | {'yes' if has_patch else 'no (no commit link in advisory)'} |

## Advisory
{(item.get('content') or '')[:3500]}

{lab}
## Safety rules for this lab
- Containers run with **no network**, read-only filesystems, no Linux capabilities and a non-root user.
- Keep it that way: don't add `network_mode: host`, don't mount your home folder, don't run it on
  shared/school machines without permission.
- Only test against these containers — never against systems you don't own.

## References
{refs}
- Advisory page: {item.get('url')}
"""


def build_kit(item, session=None):
    """Returns (filename, bytes) for a zip kit, or raises ValueError if the item has no package data."""
    ex = item.get("extra") or {}
    vulns = ex.get("vulnerabilities") or []
    if item.get("kind") != "advisory" or not vulns:
        raise ValueError("Sandbox kits are available for package advisories only.")
    v = vulns[0]
    eco, pkg = v["ecosystem"], v["package"]
    if not SAFE_NAME_RE.match(pkg):
        raise ValueError("Unexpected package name in advisory.")
    fixed = v.get("first_patched")
    if fixed and not SAFE_VER_RE.match(fixed):
        fixed = None
    vuln_ver = last_vulnerable(registry_versions(eco, pkg, session), v["vulnerable_range"])
    patch = fetch_patch(ex.get("references"), session)
    supported = eco in ("pip", "npm")

    buf = io.BytesIO()
    root = f"kit-{ex.get('ghsa_id') or item['id']}"
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(f"{root}/README.md", build_readme(item, v, vuln_ver, fixed, bool(patch), supported))
        z.writestr(f"{root}/patch.diff", patch or "# No GitHub commit/PR link was found in the advisory references.\n")
        z.writestr(f"{root}/advisory.json", json.dumps({k: item.get(k) for k in ("title", "url", "published", "content")} | {"extra": ex}, indent=2))
        if supported:
            spec = range_to_spec(v["vulnerable_range"])
            if eco == "pip":
                vuln_install = f"{pkg}=={vuln_ver}" if vuln_ver else f"{pkg}{spec or ''}"
                fixed_install = f"{pkg}=={fixed}" if fixed else pkg
                funcs = json.dumps(v.get("vulnerable_functions") or []).replace("'", "")
                z.writestr(f"{root}/vulnerable/Dockerfile", PY_DOCKERFILE.format(install=vuln_install, package=pkg, funcs=funcs))
                z.writestr(f"{root}/fixed/Dockerfile", PY_DOCKERFILE.format(install=fixed_install, package=pkg, funcs=funcs))
                z.writestr(f"{root}/lab/explore.py", EXPLORE_PY)
            else:
                vuln_install = f"{pkg}@{vuln_ver}" if vuln_ver else f"{pkg}@{v['vulnerable_range'].replace(',', '')}"
                fixed_install = f"{pkg}@{fixed}" if fixed else f"{pkg}@latest"
                z.writestr(f"{root}/vulnerable/Dockerfile", NODE_DOCKERFILE.format(install=vuln_install, package=pkg))
                z.writestr(f"{root}/fixed/Dockerfile", NODE_DOCKERFILE.format(install=fixed_install, package=pkg))
                z.writestr(f"{root}/lab/explore.js", EXPLORE_JS)
            z.writestr(f"{root}/docker-compose.yml", COMPOSE)
    data = buf.getvalue()
    Path(config.KIT_DIR).mkdir(parents=True, exist_ok=True)
    (Path(config.KIT_DIR) / f"{root}.zip").write_bytes(data)
    return f"{root}.zip", data
