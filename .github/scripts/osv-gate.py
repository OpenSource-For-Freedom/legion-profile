#!/usr/bin/env python3
"""osv-gate: stop a build when a lockfile has a known malicious package.

Checks every pinned package in a lockfile against OSV.dev and fails if
any of them has a MAL- advisory (OpenSSF malicious packages feed).

Usage:
    python3 osv-gate.py LOCKFILE [LOCKFILE ...]
    python3 osv-gate.py --scanner-results RESULTS.json

The second form reads OSV-Scanner's JSON output (--format=json) and blocks
on MAL- the same way. Use it for lockfiles this script can't read itself
(Gradle, Cargo, yarn, pnpm, poetry, uv and more).

Supported files:
    package-lock.json   npm (lockfileVersion 2 or 3)
    requirements*.txt   PyPI (every package pinned with ==)
    go.sum              Go modules

Exit codes:
    0  no known malicious packages
    1  malicious package found
    2  could not check (bad file, unpinned package, OSV unreachable)

Fails closed: if the check can't run, the build doesn't either.
Standard library only. No installs needed.
"""

import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

OSV_API = os.environ.get("OSV_API_URL", "https://api.osv.dev").rstrip("/")
BATCH_SIZE = 1000
TIMEOUT = 60
RETRIES = 3


class GateError(Exception):
    """The check could not run. Exit 2."""


# ---------- lockfile parsers ----------


def parse_npm(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    packages = data.get("packages")
    if not isinstance(packages, dict):
        raise GateError(
            f"{path}: no 'packages' section. Needs lockfileVersion 2 or 3 (npm 7+)."
        )
    out = []
    for key, meta in packages.items():
        if not key or not isinstance(meta, dict):
            continue  # root project
        if meta.get("link"):
            continue  # workspace symlink, not from the registry
        version = meta.get("version")
        if not version:
            continue
        # "name" is set for aliased installs (npm:real-name@x).
        name = meta.get("name") or key.rsplit("node_modules/", 1)[-1]
        out.append(("npm", name, version))
    return out


REQ_PIN = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*==\s*([^\s;#\\]+)"
)


def normalize_pypi(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_requirements(path):
    out = []
    unpinned = []
    continued = False
    with open(path, encoding="utf-8") as f:
        for lineno, raw in enumerate(f, 1):
            line = raw.strip()
            was_continued = continued
            continued = line.endswith("\\")
            if was_continued or not line or line.startswith("#"):
                continue
            if line.startswith("-"):
                continue  # pip options: -r, -e, --hash, --index-url
            m = REQ_PIN.match(line)
            if not m:
                unpinned.append(f"  line {lineno}: {line}")
                continue
            out.append(("PyPI", normalize_pypi(m.group(1)), m.group(3)))
    if unpinned:
        raise GateError(
            f"{path}: every package must be pinned with == so it can be checked.\n"
            + "\n".join(unpinned)
        )
    return out


def parse_go_sum(path):
    out = set()
    with open(path, encoding="utf-8") as f:
        for line in f:
            parts = line.split()
            if len(parts) != 3:
                continue
            module, version, _ = parts
            version = version.removesuffix("/go.mod")
            out.add(("Go", module, version.removeprefix("v")))
    return sorted(out)


def parse(path):
    base = os.path.basename(path)
    if not os.path.isfile(path):
        raise GateError(f"{path}: file not found")
    if base == "package-lock.json":
        return parse_npm(path)
    if base.startswith("requirements") and base.endswith(".txt"):
        return parse_requirements(path)
    if base == "go.sum":
        return parse_go_sum(path)
    raise GateError(
        f"{path}: unsupported file. Use package-lock.json, requirements*.txt or go.sum."
    )


# ---------- OSV ----------


def post(endpoint, body):
    data = json.dumps(body).encode()
    last = None
    for attempt in range(1, RETRIES + 1):
        req = urllib.request.Request(
            f"{OSV_API}{endpoint}",
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                return json.load(resp)
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as e:
            last = e
            if attempt < RETRIES:
                time.sleep(2 * attempt)
    raise GateError(f"OSV request to {endpoint} failed after {RETRIES} tries: {last}")


def query(pkg):
    eco, name, version = pkg
    return {"package": {"ecosystem": eco, "name": name}, "version": version}


def all_ids_for(pkg):
    """Single query with paging. Used when a batch result is cut short."""
    ids = []
    body = query(pkg)
    while True:
        resp = post("/v1/query", body)
        ids += [v["id"] for v in resp.get("vulns", [])]
        token = resp.get("next_page_token")
        if not token:
            return ids
        body = dict(query(pkg), page_token=token)


def check(packages):
    """Return {pkg: [advisory ids]} for packages with any advisory."""
    found = {}
    for start in range(0, len(packages), BATCH_SIZE):
        chunk = packages[start : start + BATCH_SIZE]
        resp = post("/v1/querybatch", {"queries": [query(p) for p in chunk]})
        results = resp.get("results")
        if not isinstance(results, list) or len(results) != len(chunk):
            raise GateError("OSV returned an unexpected response. Not trusting it.")
        for pkg, result in zip(chunk, results):
            if result.get("next_page_token"):
                ids = all_ids_for(pkg)
            else:
                ids = [v["id"] for v in result.get("vulns", [])]
            if ids:
                found[pkg] = ids
    return found


# ---------- main ----------


def safe(text):
    """Keep lockfile text from forming workflow commands in the log."""
    return re.sub(r"[^\x20-\x7e]", "?", text).replace("::", ": :")


def check_scanner_results(path):
    """Read OSV-Scanner JSON. Return exit code like main()."""
    if not os.path.isfile(path) or os.path.getsize(path) == 0:
        print("::error::OSV-Scanner wrote no results. The scan did not finish. Build stopped.")
        return 2
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except json.JSONDecodeError as e:
        print(f"::error::OSV-Scanner results are not valid JSON ({e}). Build stopped.")
        return 2
    malicious, advisories, packages = [], 0, 0
    for result in data.get("results") or []:
        source = safe(str((result.get("source") or {}).get("path", "?")))
        for entry in result.get("packages") or []:
            packages += 1
            pkg = entry.get("package") or {}
            vulns = entry.get("vulnerabilities") or []
            ids = set()
            for v in vulns:
                ids.add(str(v.get("id", "")))
                ids.update(str(a) for a in v.get("aliases") or [])
            mal = sorted(i for i in ids if i.startswith("MAL-"))
            name = safe(f"{pkg.get('ecosystem', '?')} {pkg.get('name', '?')}@{pkg.get('version', '?')}")
            if mal:
                malicious.append(f"  {name}  {', '.join(mal)}  ({source})")
            elif vulns:
                advisories += 1
                print(f"advisory: {name}  {', '.join(sorted(safe(i) for i in ids if i))}")
    print(f"OSV-Scanner reported on {packages} packages with advisories.")
    if advisories:
        print(f"{advisories} packages have advisories that are not malware.")
        print("Those don't stop the build here. Handle them with your normal patching.")
    if malicious:
        print("::error::Known malicious package found by OSV-Scanner. Build stopped.")
        print("\n".join(malicious))
        print("Remove the package. Treat any machine that installed it as compromised.")
        return 1
    print("No known malicious packages.")
    return 0


def main(argv):
    if len(argv) == 2 and argv[0] == "--scanner-results":
        return check_scanner_results(argv[1])
    if not argv:
        print(__doc__.strip(), file=sys.stderr)
        return 2

    try:
        packages = []
        for path in argv:
            parsed = parse(path)
            print(f"{path}: {len(parsed)} packages")
            packages += parsed
        packages = sorted(set(packages))
        found = check(packages) if packages else {}
    except GateError as e:
        print("::error::osv-gate could not run. Build stopped.")
        for line in str(e).splitlines():
            print(safe(line))
        return 2

    malicious = []
    advisories = 0
    for pkg, ids in sorted(found.items()):
        mal = [i for i in ids if i.startswith("MAL-")]
        other = [i for i in ids if not i.startswith("MAL-")]
        eco, name, version = (safe(x) for x in pkg)
        if mal:
            malicious.append(f"  {eco} {name}@{version}  {', '.join(mal)}")
        if other:
            advisories += 1
            print(f"advisory: {eco} {name}@{version}  {', '.join(other)}")

    print(f"Checked {len(packages)} packages against OSV.")
    if advisories:
        print(f"{advisories} packages have advisories that are not malware.")
        print("Those don't stop the build here. Handle them with your normal patching.")

    if malicious:
        print("::error::Known malicious package in lockfile. Build stopped.")
        print("\n".join(malicious))
        print("Remove the package. Treat any machine that installed it as compromised.")
        return 1

    print("No known malicious packages.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
