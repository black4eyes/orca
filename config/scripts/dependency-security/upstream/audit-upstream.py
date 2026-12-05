#!/usr/bin/env python3
"""Read-only upstream preflight. Run the installed, reviewed copy with Python 3.11+."""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from datetime import datetime, timezone
from pathlib import Path

UPSTREAM = "https://github.com/stablyai/orca.git"
FORK = "https://github.com/black4eyes/orca.git"
TOOL_REV = "80832916863c79a02e62b597e6ccecb314005ace"
STATE = Path.home() / ".local/share/orca-upstream-audit"
TOOLS = STATE / "runtime"
POLICY_FILES = (
    "config/scripts/dependency-security/upstream/fork-upstream-candidate.mjs",
    "config/scripts/dependency-security/audit-tools/check-dependency-security.mjs",
    "config/scripts/dependency-security/audit-tools/dependency-security-audit.mjs",
    "config/scripts/tool-invocation/pnpm-cli-invocation.mjs",
    "config/dependency-security-exceptions.json",
    "config/cargo-deny.toml",
)
# These determine the toolchain that interprets the policy.
TOOL_INPUTS = (*POLICY_FILES, "src/packages/process-host",
               ".github/actions/audit-fork-candidate", ".github/actions/setup-pnpm")
LOCK_NAMES = {"pnpm-lock.yaml", "Cargo.lock", "Cargo.toml", "package-lock.json",
              "npm-shrinkwrap.json", "yarn.lock", "bun.lock", "bun.lockb", "uv.lock",
              "poetry.lock", "go.sum", "Gemfile.lock"}


def audit(run, repo, requested, result, release_tag=None):
    env = {
        "HOME": str(Path.home()), "PATH": str(TOOLS / "bin") + os.pathsep + os.defpath,
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0", "GIT_NO_REPLACE_OBJECTS": "1",
        "CARGO_HOME": str(STATE / "cargo-cache"), "CI": "true",
        "GEM_HOME": str(TOOLS / "gems"), "GEM_PATH": str(TOOLS / "gems"),
        "npm_execpath": str(TOOLS / "bin/pnpm"),
    }

    def call(args, *, log=None, cwd=run, timeout=180):
        with (run / "commands.stderr").open("ab") as errors:
            if log:
                with (run / log).open("wb") as out:
                    return subprocess.run(args, env=env, cwd=cwd, stdout=out,
                                          stderr=subprocess.STDOUT, timeout=timeout).returncode
            return subprocess.run(args, env=env, cwd=cwd, stdout=subprocess.PIPE,
                                  stderr=errors, check=True, timeout=timeout).stdout

    git = ["git", "-c", "core.hooksPath=" + os.devnull, "-c", "fetch.fsckObjects=true",
           "-c", "protocol.allow=never", "-c", "protocol.https.allow=always"]
    # Reuse local objects, never the working tree, index, hooks or remote configuration.
    objects = call([*git, "-C", repo, "rev-parse", "--path-format=absolute", "--git-path", "objects"])
    odb = run / "objects.git"
    call([*git, "init", "--bare", "--template=", odb])
    (odb / "objects/info/alternates").write_bytes(objects)
    shallow = Path(call([*git, "-C", repo, "rev-parse", "--path-format=absolute",
                         "--git-path", "shallow"]).decode().strip())
    if shallow.is_file():
        (odb / "shallow").write_bytes(shallow.read_bytes())
    git += ["--git-dir", str(odb)]
    call([*git, "update-ref", "refs/audit/cache/fork", TOOL_REV])
    cached = subprocess.run(["git", "-C", repo, "rev-parse", "--verify",
                             "refs/orca-upstream/candidate"], env=env,
                            capture_output=True, check=False)
    if cached.returncode == 0:
        call([*git, "update-ref", "refs/audit/cache/upstream", cached.stdout.decode().strip()])
    for url, ref in ((FORK, "refs/audit/fork"), (UPSTREAM, "refs/audit/upstream")):
        call([*git, "fetch", "--no-tags", "--no-recurse-submodules", "--no-write-fetch-head",
              url, "refs/heads/main:" + ref])
    fork = call([*git, "rev-parse", "refs/audit/fork"]).decode().strip()
    tip = call([*git, "rev-parse", "refs/audit/upstream"]).decode().strip()
    base = call([*git, "show", fork + ":config/fork-upstream.sha"]).decode().strip()
    candidate = requested or tip
    result.update(fork=fork, base=base, upstream_tip=tip, candidate=candidate)
    for sha in (base, candidate):
        if not re.fullmatch("[0-9a-f]{40}", sha):
            raise ValueError("Expected a full lowercase commit SHA")
    main_anchor = candidate
    if release_tag is not None:
        if not requested or not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", release_tag):
            raise ValueError("A release audit requires a vX.Y.Z tag and an explicit candidate SHA")
        call([*git, "fetch", "--no-tags", "--no-recurse-submodules", "--no-write-fetch-head",
              UPSTREAM, "refs/tags/" + release_tag + ":refs/audit/release"])
        tagged = call([*git, "rev-parse", "refs/audit/release^{commit}"]).decode().strip()
        if tagged != candidate:
            raise ValueError("Official release tag does not match the requested candidate SHA")
        main_anchor = call([*git, "merge-base", candidate, tip]).decode().strip()
        call([*git, "merge-base", "--is-ancestor", base, main_anchor])
        commits = call([*git, "rev-list", "--reverse", tip + ".." + candidate]).decode().splitlines()
        result.update(release_tag=release_tag, main_merge_base=main_anchor, release_only_commits=commits)
    initial_base = call([*git, "show", TOOL_REV + ":config/fork-upstream.sha"]).decode().strip()
    for a, b in ((TOOL_REV, fork), (initial_base, base), (base, candidate), (main_anchor, tip)):
        call([*git, "merge-base", "--is-ancestor", a, b])
    changed_tools = call([*git, "diff", "--name-only", TOOL_REV, fork, "--", *TOOL_INPUTS])
    if changed_tools:
        (run / "changed-policy.txt").write_bytes(changed_tools)
        raise ValueError("Trusted fork toolchain changed; review and repin the audit runtime")
    for path in POLICY_FILES:
        dest = run / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(call([*git, "show", TOOL_REV + ":" + path]))
    (run / "node_modules").symlink_to(TOOLS / "node_modules", target_is_directory=True)
    node = str(TOOLS / "bin/node")
    source = """
import {inspectForkCandidate,extractForkAuditInputs} from './config/scripts/dependency-security/upstream/fork-upstream-candidate.mjs';
import {writeFileSync} from 'node:fs';
const [repo,base,candidate] = process.argv.slice(1);
writeFileSync('changes.json',JSON.stringify(inspectForkCandidate(repo,base,candidate),null,2));
extractForkAuditInputs(repo,candidate,'inputs');
"""
    call([node, "--input-type=module", "-e", source, str(odb), base, candidate])
    changes = json.loads((run / "changes.json").read_text())
    result["protected_paths"] = len(changes["sensitivePaths"])
    inputs = run / "inputs"
    files = call([*git, "ls-tree", "-rz", "--name-only", candidate]).decode().split("\0")
    ruby_lock = "mobile/Gemfile.lock"
    if not call([*git, "ls-tree", candidate, "--", ruby_lock]).startswith(b"100644 blob "):
        raise ValueError("Expected a regular mobile/Gemfile.lock")
    ruby_dir = run / "ruby-input"
    ruby_dir.mkdir()
    (ruby_dir / "Gemfile.lock").write_bytes(call([*git, "cat-file", "blob", candidate + ":" + ruby_lock]))
    ruby_text = (ruby_dir / "Gemfile.lock").read_text()
    sections = set(re.findall(r"^[A-Z][A-Z ]+$", ruby_text, re.M))
    if ("GEM" not in sections or sections - {"GEM", "PLATFORMS", "DEPENDENCIES", "CHECKSUMS",
                                            "BUNDLED WITH", "RUBY VERSION"} or
            re.findall(r"^  remote: (.+)$", ruby_text, re.M) != ["https://rubygems.org/"]):
        raise ValueError("Review new Ruby lockfile source or format")
    (ruby_dir / "Gemfile").write_text("")
    uncovered = [f for f in files if f != ruby_lock and Path(f).name in LOCK_NAMES and not (inputs / f).is_file()]
    if uncovered:
        (run / "uncovered.json").write_text(json.dumps(uncovered, indent=2))
        result["uncovered_inputs"] = len(uncovered)
    if call([TOOLS / "bin/pnpm", "--version"]).decode().strip() != "12.18.0":
        raise ValueError("Expected pnpm 12.18.0")
    if not re.fullmatch(r"cargo-deny 0\.20\.2", call([TOOLS / "bin/cargo-deny", "--version"]).decode().strip()):
        raise ValueError("Expected cargo-deny 0.20.2")
    js = call([node, POLICY_FILES[1], "--lockfile-only", inputs], log="pnpm.log", timeout=750)
    reports = [json.loads(p.read_text()) for p in (run / "tmp/dependency-security").glob("*.json")]
    blockers = sorted({f["advisory"] for r in reports for f in r.get("findings", []) if f["blocking"]})
    result.update(js_workspaces=len(reports), blocking_advisories=blockers)
    problems = ["Unaudited lockfile or manifest; see uncovered.json"] if uncovered else []
    if len(reports) != len(list(inputs.rglob("pnpm-lock.yaml"))) or any("error" in r for r in reports):
        problems.append("Incomplete pnpm audit")
    if js and not blockers:
        problems.append("pnpm checker failed")
    crates = sorted(inputs.rglob("Cargo.toml"))
    if not crates:
        problems.append("No Rust manifests audited")
    result["rust"] = {}
    for manifest in crates:
        lock = tomllib.loads(manifest.with_name("Cargo.lock").read_text())
        if any(p.get("source", "registry+https://github.com/rust-lang/crates.io-index") !=
               "registry+https://github.com/rust-lang/crates.io-index" for p in lock["package"]):
            raise ValueError("Unreviewed Rust dependency source")
        manifest_text = manifest.read_text()
        parsed = tomllib.loads(manifest_text)
        groups = [parsed, *parsed.get("target", {}).values()]
        for group in groups:
            for name in ("dependencies", "dev-dependencies", "build-dependencies"):
                for spec in group.get(name, {}).values():
                    if isinstance(spec, dict) and {"git", "path", "registry", "workspace"} & spec.keys():
                        raise ValueError("Review Rust dependency source before auditing")
        if {"workspace", "patch", "replace"} & parsed.keys() or "workspace" in parsed.get("package", {}):
            raise ValueError("Review Rust workspace or source override before auditing")
        crate = manifest.parent.name
        rc = call([TOOLS / "bin/cargo-deny", "--manifest-path", manifest, "--locked",
                   "--config", run / POLICY_FILES[-1], "check", "advisories"],
                  log=crate + ".log", timeout=300)
        result["rust"][crate] = rc
        if rc:
            problems.append("Rust advisories check failed: " + crate)
    db = run / "ruby-advisory-db"
    call([*git[:git.index("--git-dir")], "clone", "--quiet", "--depth=1", "--template=",
          "https://github.com/rubysec/ruby-advisory-db.git", db])
    result["rubysec_revision"] = call(["git", "-C", db, "rev-parse", "HEAD"]).decode().strip()
    issues = ruby_findings(call, ruby_dir, db, run / "ruby.json", "ruby.log")
    result["ruby_findings"] = len(issues)
    if problems:
        raise ValueError(", ".join(problems))
    if blockers or issues:
        compare_blockers(run, odb, base, reports, issues, db, node, git, call, result)
    if blockers or issues:
        return "BLOCKED", 1
    if changes["sensitivePaths"] or result.get("release_only_commits"):
        return "REVIEW_REQUIRED", 2
    return "AUTOMATED_CHECKS_PASSED", 0


def ruby_findings(call, cwd, db, output, log):
    rc = call(["/usr/bin/ruby", "-I" + str(TOOLS / "gems/gems/bundler-2.4.22/lib"),
               TOOLS / "gems/gems/bundler-audit-0.9.3/bin/bundler-audit",
               "check", "--database", db, "--format", "json", "--output", output],
              log=log, cwd=cwd)
    issues = json.loads(output.read_text())["results"]
    if rc != int(bool(issues)):
        raise ValueError("Incomplete Ruby audit")
    return issues


def compare_blockers(run, odb, base, reports, issues, db, node, git, call, result):
    """Recheck only affected ecosystems against the recorded upstream baseline."""
    before = run / "baseline"
    before.mkdir()
    rows = []
    affected = [r for r in reports if any(f["blocking"] for f in r["findings"])]
    if affected:
        for path in POLICY_FILES:
            dest = before / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(run / path, dest)
        (before / "node_modules").symlink_to(TOOLS / "node_modules", target_is_directory=True)
        extract = """
import {extractForkAuditInputs} from './config/scripts/dependency-security/upstream/fork-upstream-candidate.mjs';
extractForkAuditInputs(process.argv[1],process.argv[2],'inputs');
"""
        call([node, "--input-type=module", "-e", extract, str(odb), base], cwd=before)
        workspaces = [r["workspace"] for r in affected]
        rc = call([node, POLICY_FILES[1], "--lockfile-only", before / "inputs", *workspaces],
                  cwd=before, log="baseline-pnpm.log", timeout=750)
        previous = {}
        for path in (before / "tmp/dependency-security").glob("*.json"):
            report = json.loads(path.read_text())
            previous[report["workspace"]] = report
        if (rc not in (0, 1) or set(previous) != set(workspaces)
                or any("error" in r for r in previous.values())):
            raise ValueError("Incomplete baseline pnpm comparison")
        for report in affected:
            workspace = report["workspace"]
            advisories = {a["github_advisory_id"]: a for a in report["audit"]["advisories"].values()}
            for f in report["findings"]:
                if f["blocking"]:
                    baseline_versions = sorted({b["version"] for b in previous[workspace]["findings"]
                                                if b["blocking"] and b["package"] == f["package"]
                                                and b["advisory"] == f["advisory"]})
                    rows.append(dict(ecosystem="npm", workspace=workspace, package=f["package"],
                                     version=f["version"], advisory=f["advisory"],
                                     baseline_blocked_versions=baseline_versions,
                                     patched_range=advisories[f["advisory"]].get("patched_versions")))
    if issues:
        old_lock = call([*git, "cat-file", "blob", base + ":mobile/Gemfile.lock"])
        if old_lock == (run / "ruby-input/Gemfile.lock").read_bytes():
            prior_issues = issues
        else:
            (before / "Gemfile.lock").write_bytes(old_lock)
            (before / "Gemfile").write_text("")
            prior_issues = ruby_findings(call, before, db, before / "ruby.json", "baseline-ruby.log")
        for issue in issues:
            if issue["type"] != "unpatched_gem":
                rows.append(dict(ecosystem="ruby", workspace="mobile", source_issue=issue["type"]))
                continue
            gem, advisory = issue["gem"], issue["advisory"]
            prior = sorted({x["gem"]["version"] for x in prior_issues
                            if x["type"] == "unpatched_gem" and x["gem"]["name"] == gem["name"]
                            and x["advisory"]["id"] == advisory["id"]})
            rows.append(dict(ecosystem="ruby", workspace="mobile", package=gem["name"],
                             version=gem["version"], advisory=advisory["id"],
                             baseline_blocked_versions=prior, patched_range=advisory.get("patched_versions")))
    (run / "dependency-review.json").write_text(json.dumps(rows, indent=2) + "\n")
    result["dependency_review"] = "dependency-review.json"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path.home() / "workspace/orca")
    parser.add_argument("--candidate", help="Full official candidate SHA (default: main tip)")
    parser.add_argument("--release-tag", help="Verify an official release tag against --candidate")
    args = parser.parse_args()
    os.umask(0o077)
    reports = STATE / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    started = datetime.now(timezone.utc)
    run = Path(tempfile.mkdtemp(prefix=started.strftime("%Y%m%dT%H%M%SZ-"), dir=reports))
    result = dict(started=started.isoformat(), upstream=UPSTREAM, fork_url=FORK,
                  policy=TOOL_REV, report=str(run))
    try:
        status, code = audit(run, args.repo.resolve(), args.candidate, result, args.release_tag)
    except (ValueError, OSError, KeyError, subprocess.SubprocessError) as exc:
        status, code = "ERROR", 3
        result["error"] = str(exc)[:500]
    result["status"] = status
    (run / "summary.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, separators=(",", ":")))
    return code


if __name__ == "__main__":
    sys.exit(main())
