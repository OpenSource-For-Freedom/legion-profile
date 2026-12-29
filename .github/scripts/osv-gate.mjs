#!/usr/bin/env node
// osv-gate (Node version): stop a build when a lockfile has a known malicious package.
// Same rules as osv-gate.py, for jobs that have Node but no Python (node containers).
//
// Usage: node osv-gate.mjs LOCKFILE [LOCKFILE ...]
// Files: package-lock.json (npm 7+), requirements*.txt (pinned with ==), go.sum
// Exit: 0 clean, 1 malicious package found, 2 could not check (fails closed).
// Node 18 or newer, no dependencies.

import { readFileSync, existsSync, statSync } from "node:fs";
import { basename } from "node:path";

const OSV_API = (process.env.OSV_API_URL || "https://api.osv.dev").replace(/\/$/, "");
const BATCH = 1000;
const RETRIES = 3;

class GateError extends Error {}

const safe = (t) => String(t).replace(/[^\x20-\x7e]/g, "?").replaceAll("::", ": :");

function parseNpm(path) {
  const data = JSON.parse(readFileSync(path, "utf8"));
  if (!data.packages || typeof data.packages !== "object") {
    throw new GateError(`${path}: no 'packages' section. Needs lockfileVersion 2 or 3 (npm 7+).`);
  }
  const out = [];
  for (const [key, meta] of Object.entries(data.packages)) {
    if (!key || !meta || typeof meta !== "object" || meta.link || !meta.version) continue;
    const name = meta.name || key.split("node_modules/").pop();
    out.push(["npm", name, meta.version]);
  }
  return out;
}

const REQ_PIN = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*==\s*([^\s;#\\]+)/;

function parseRequirements(path) {
  const out = [];
  const unpinned = [];
  let continued = false;
  readFileSync(path, "utf8").split("\n").forEach((raw, i) => {
    const line = raw.trim();
    const wasContinued = continued;
    continued = line.endsWith("\\");
    if (wasContinued || !line || line.startsWith("#") || line.startsWith("-")) return;
    const m = REQ_PIN.exec(line);
    if (!m) { unpinned.push(`  line ${i + 1}: ${line}`); return; }
    out.push(["PyPI", m[1].replace(/[-_.]+/g, "-").toLowerCase(), m[3]]);
  });
  if (unpinned.length) {
    throw new GateError(`${path}: every package must be pinned with == so it can be checked.\n${unpinned.join("\n")}`);
  }
  return out;
}

function parseGoSum(path) {
  const seen = new Map();
  for (const line of readFileSync(path, "utf8").split("\n")) {
    const parts = line.trim().split(/\s+/);
    if (parts.length !== 3) continue;
    const version = parts[1].replace(/\/go\.mod$/, "").replace(/^v/, "");
    seen.set(`${parts[0]}@${version}`, ["Go", parts[0], version]);
  }
  return [...seen.values()];
}

function parse(path) {
  if (!existsSync(path) || !statSync(path).isFile()) throw new GateError(`${path}: file not found`);
  const base = basename(path);
  if (base === "package-lock.json") return parseNpm(path);
  if (base.startsWith("requirements") && base.endsWith(".txt")) return parseRequirements(path);
  if (base === "go.sum") return parseGoSum(path);
  throw new GateError(`${path}: unsupported file. Use package-lock.json, requirements*.txt or go.sum.`);
}

async function post(endpoint, body) {
  let last;
  for (let attempt = 1; attempt <= RETRIES; attempt++) {
    try {
      const res = await fetch(`${OSV_API}${endpoint}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(60000),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return await res.json();
    } catch (e) {
      last = e;
      if (attempt < RETRIES) await new Promise((r) => setTimeout(r, 2000 * attempt));
    }
  }
  throw new GateError(`OSV request to ${endpoint} failed after ${RETRIES} tries: ${last}`);
}

const query = ([ecosystem, name, version]) => ({ package: { ecosystem, name }, version });

async function allIdsFor(pkg) {
  const ids = [];
  let body = query(pkg);
  for (;;) {
    const resp = await post("/v1/query", body);
    ids.push(...(resp.vulns || []).map((v) => v.id));
    if (!resp.next_page_token) return ids;
    body = { ...query(pkg), page_token: resp.next_page_token };
  }
}

async function check(packages) {
  const found = new Map();
  for (let start = 0; start < packages.length; start += BATCH) {
    const chunk = packages.slice(start, start + BATCH);
    const resp = await post("/v1/querybatch", { queries: chunk.map(query) });
    if (!Array.isArray(resp.results) || resp.results.length !== chunk.length) {
      throw new GateError("OSV returned an unexpected response. Not trusting it.");
    }
    for (let i = 0; i < chunk.length; i++) {
      const r = resp.results[i];
      const ids = r.next_page_token ? await allIdsFor(chunk[i]) : (r.vulns || []).map((v) => v.id);
      if (ids.length) found.set(chunk[i], ids);
    }
  }
  return found;
}

async function main(argv) {
  if (!argv.length) { console.error("Usage: node osv-gate.mjs LOCKFILE [LOCKFILE ...]"); return 2; }
  let packages = [];
  let found;
  try {
    for (const path of argv) {
      const parsed = parse(path);
      console.log(`${path}: ${parsed.length} packages`);
      packages.push(...parsed);
    }
    const uniq = new Map(packages.map((p) => [p.join("\u0000"), p]));
    packages = [...uniq.values()];
    found = packages.length ? await check(packages) : new Map();
  } catch (e) {
    console.log("::error::osv-gate could not run. Build stopped.");
    for (const line of String(e.message || e).split("\n")) console.log(safe(line));
    return 2;
  }
  const malicious = [];
  let advisories = 0;
  for (const [pkg, ids] of found) {
    const [eco, name, version] = pkg.map(safe);
    const mal = ids.filter((i) => i.startsWith("MAL-"));
    const other = ids.filter((i) => !i.startsWith("MAL-"));
    if (mal.length) malicious.push(`  ${eco} ${name}@${version}  ${mal.join(", ")}`);
    if (other.length) { advisories++; console.log(`advisory: ${eco} ${name}@${version}  ${other.join(", ")}`); }
  }
  console.log(`Checked ${packages.length} packages against OSV.`);
  if (advisories) {
    console.log(`${advisories} packages have advisories that are not malware.`);
    console.log("Those don't stop the build here. Handle them with your normal patching.");
  }
  if (malicious.length) {
    console.log("::error::Known malicious package in lockfile. Build stopped.");
    console.log(malicious.join("\n"));
    console.log("Remove the package. Treat any machine that installed it as compromised.");
    return 1;
  }
  console.log("No known malicious packages.");
  return 0;
}

process.exitCode = await main(process.argv.slice(2));
