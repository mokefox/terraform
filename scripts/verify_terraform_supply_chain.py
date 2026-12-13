#!/usr/bin/env python3
"""
Terraform Software Supply-Chain Verifier (HCSEC-2026-64 Mitigation).

Verifies defenses against HashiCorp repository/CI compromise risks
(cf. https://blog.flatt.tech/entry/hashicorp_repo_compromise / HCSEC-2026-64):
  1. Exact provider version pinning ('=' or explicit '<=' upper bound) — blocks floating '~>'.
  2. Presence and cryptographic hash integrity ('h1:' and 'zh:') of .terraform.lock.hcl.
  3. Safe CI/CD & script practices: SHA-256 verification for HashiCorp binary downloads,
     'terraform init -lockfile=readonly', prohibition of 'terraform init -upgrade',
     and commit-SHA pinning for GitHub Actions (e.g., hashicorp/setup-terraform).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import List, Optional, Tuple


SKIP_DIRS = {".git", ".terraform", ".pytest_cache", "__pycache__", "node_modules", ".gemini"}

SHA1_40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
TF_INIT_RE = re.compile(r"\bterraform\s+init\b([^\n]*)")
USES_ACTION_RE = re.compile(r"uses:\s*([^\s#]+)")
HASHICORP_URL_RE = re.compile(r"releases\.hashicorp\.com")
CHECKSUM_VERIFY_RE = re.compile(r"(sha256sum\s+-c|shasum\s+-a\s+256\s+-c|gpg\s+--verify)")


@dataclass
class Finding:
    rule_id: str
    severity: str  # CRITICAL, HIGH, MEDIUM
    path: str
    message: str


def _is_safe_version_constraint(constraint: str) -> bool:
    c = constraint.strip()
    if not c:
        return False
    if "~>" in c:
        return False
    if re.match(r"^=?\s*\d+\.\d+\.\d+$", c):
        return True
    if "<=" in c and ">" not in c.replace(">=", ""):
        # Bounded range such as ">= 6.47.0, <= 6.49.0"
        return True
    return False


def _extract_braced_block(text: str, start_brace_idx: int) -> Tuple[str, int]:
    depth = 0
    for idx in range(start_brace_idx, len(text)):
        ch = text[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start_brace_idx + 1 : idx], idx + 1
    return text[start_brace_idx + 1 :], len(text)


def audit_tf_required_providers(tf_path: Path, rel_path: str) -> Tuple[List[Finding], bool]:
    findings: List[Finding] = []
    has_required_providers = False
    content = tf_path.read_text(encoding="utf-8", errors="replace")

    for m in re.finditer(r"\brequired_providers\s*\{", content):
        has_required_providers = True
        brace_idx = content.find("{", m.start())
        block, _ = _extract_braced_block(content, brace_idx)

        pos = 0
        while pos < len(block):
            pm = re.search(r"([A-Za-z0-9_-]+)\s*=\s*\{", block[pos:])
            if not pm:
                break
            prov_name = pm.group(1)
            sub_start = pos + pm.end() - 1
            sub_block, next_pos = _extract_braced_block(block, sub_start)
            pos = next_pos

            vm = re.search(r'version\s*=\s*"([^"]*)"', sub_block)
            if not vm:
                findings.append(Finding(
                    rule_id="HCSEC-PROV-UNCONSTRAINED",
                    severity="CRITICAL",
                    path=rel_path,
                    message=f"Provider '{prov_name}' has no version constraint; pin exact version with '='.",
                ))
                continue

            ver = vm.group(1)
            if not _is_safe_version_constraint(ver):
                findings.append(Finding(
                    rule_id="HCSEC-PROV-FLOATING",
                    severity="CRITICAL",
                    path=rel_path,
                    message=(
                        f"Provider '{prov_name}' uses floating constraint '{ver}'. "
                        "Pin exact version ('= X.Y.Z') or explicit upper bound ('<= X.Y.Z') to mitigate HCSEC-2026-64."
                    ),
                ))

    return findings, has_required_providers


def audit_lockfile(lock_path: Path, rel_path: str) -> List[Finding]:
    findings: List[Finding] = []
    content = lock_path.read_text(encoding="utf-8", errors="replace")

    providers = list(re.finditer(r'provider\s+"([^"]+)"\s*\{', content))
    if not providers:
        findings.append(Finding(
            rule_id="HCSEC-LOCK-EMPTY",
            severity="HIGH",
            path=rel_path,
            message="Lockfile contains no provider entries.",
        ))
        return findings

    for pm in providers:
        prov_url = pm.group(1)
        brace_idx = content.find("{", pm.start())
        block, _ = _extract_braced_block(content, brace_idx)

        cm = re.search(r'constraints\s*=\s*"([^"]*)"', block)
        if cm:
            cval = cm.group(1).strip()
            if cval.startswith("="):
                findings.append(Finding(
                    rule_id="HCSEC-LOCK-NONNORMALIZED-CONSTRAINT",
                    severity="HIGH",
                    path=rel_path,
                    message=(
                        f"Lockfile provider '{prov_url}' uses non-normalized constraints '{cval}'. "
                        "Remove leading '=' so 'terraform init -lockfile=readonly' accepts it."
                    ),
                ))
            elif not _is_safe_version_constraint(cval):
                findings.append(Finding(
                    rule_id="HCSEC-LOCK-FLOATING-CONSTRAINT",
                    severity="HIGH",
                    path=rel_path,
                    message=f"Lockfile provider '{prov_url}' records floating constraints '{cval}'.",
                ))

        has_h1 = '"h1:' in block
        has_zh = '"zh:' in block
        if not (has_h1 and has_zh):
            findings.append(Finding(
                rule_id="HCSEC-LOCK-MISSING-HASHES",
                severity="CRITICAL",
                path=rel_path,
                message=(
                    f"Lockfile provider '{prov_url}' is missing required cryptographic hashes "
                    f"(h1={has_h1}, zh={has_zh})."
                ),
            ))

    return findings


def audit_script_or_workflow(file_path: Path, rel_path: str) -> List[Finding]:
    findings: List[Finding] = []
    content = file_path.read_text(encoding="utf-8", errors="replace")

    # 1. Check HashiCorp binary downloads for checksum/GPG verification
    if HASHICORP_URL_RE.search(content):
        if not CHECKSUM_VERIFY_RE.search(content):
            findings.append(Finding(
                rule_id="HCSEC-CI-UNVERIFIED-BINARY",
                severity="CRITICAL",
                path=rel_path,
                message=(
                    "Downloads HashiCorp binary from releases.hashicorp.com without SHA-256 "
                    "checksum or GPG signature verification."
                ),
            ))

    # 2. Check terraform init invocations
    for m in TF_INIT_RE.finditer(content):
        args = m.group(1)
        if "-upgrade" in args:
            findings.append(Finding(
                rule_id="HCSEC-INIT-UPGRADE",
                severity="CRITICAL",
                path=rel_path,
                message="Prohibited 'terraform init -upgrade' detected; automatic upgrades are blocked under HCSEC-2026-64.",
            ))
        if "-lockfile=readonly" not in args:
            findings.append(Finding(
                rule_id="HCSEC-INIT-MUTABLE-LOCKFILE",
                severity="HIGH",
                path=rel_path,
                message="'terraform init' invoked without '-lockfile=readonly'.",
            ))

    # 3. Check GitHub Actions uses: pinning in workflow YAML
    if file_path.suffix in {".yml", ".yaml"} and ".github" in file_path.parts:
        for m in USES_ACTION_RE.finditer(content):
            ref_target = m.group(1).strip("'\"")
            if "@" not in ref_target:
                continue
            action_name, ref = ref_target.rsplit("@", 1)
            if action_name.startswith("hashicorp/") and not SHA1_40_RE.match(ref):
                findings.append(Finding(
                    rule_id="HCSEC-GHA-UNPINNED-HASHICORP",
                    severity="CRITICAL",
                    path=rel_path,
                    message=f"HashiCorp GitHub Action '{ref_target}' is not pinned to a 40-char commit SHA.",
                ))

    return findings


def audit_directory(target_dir: Path) -> List[Finding]:
    findings: List[Finding] = []
    root = target_dir.resolve()
    dirs_with_req_providers: set[Path] = set()

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        cur_dir = Path(dirpath)

        for fname in sorted(filenames):
            fpath = cur_dir / fname
            rel = str(fpath.relative_to(root))

            if fname.endswith(".tf"):
                tf_findings, has_rp = audit_tf_required_providers(fpath, rel)
                findings.extend(tf_findings)
                if has_rp:
                    dirs_with_req_providers.add(cur_dir)

            elif fname == ".terraform.lock.hcl":
                findings.extend(audit_lockfile(fpath, rel))

            elif fname.endswith((".sh", ".yml", ".yaml")) and (
                ".github" in fpath.parts or "scripts" in fpath.parts
            ):
                findings.extend(audit_script_or_workflow(fpath, rel))

    # Every non-module root/stack directory defining required_providers must have .terraform.lock.hcl
    for d in sorted(dirs_with_req_providers):
        if "modules" in d.parts:
            continue
        if not (d / ".terraform.lock.hcl").is_file():
            rel_dir = str(d.relative_to(root)) if d != root else "."
            findings.append(Finding(
                rule_id="HCSEC-LOCK-MISSING",
                severity="CRITICAL",
                path=rel_dir,
                message=f"Root/stack directory '{rel_dir}' defines required_providers but lacks .terraform.lock.hcl.",
            ))

    return findings


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify Terraform supply-chain mitigations for HCSEC-2026-64."
    )
    parser.add_argument("--target-dir", default=".", help="Directory to audit")
    parser.add_argument("--json", action="store_true", help="Output JSON report")
    parser.add_argument(
        "--exit-code",
        action="store_true",
        help="Exit non-zero if CRITICAL or HIGH findings exist",
    )
    args = parser.parse_args(argv)

    target = Path(args.target_dir)
    if not target.exists():
        print(f"Target directory does not exist: {target}", file=sys.stderr)
        return 2

    findings = audit_directory(target)

    if args.json:
        print(json.dumps([asdict(f) for f in findings], indent=2, ensure_ascii=False))
    else:
        if not findings:
            print("[OK] HCSEC-2026-64 supply-chain verification passed with 0 findings.")
        else:
            for f in findings:
                print(f"[{f.severity}] {f.rule_id} ({f.path}): {f.message}")

    has_blocking = any(f.severity in {"CRITICAL", "HIGH"} for f in findings)
    if args.exit_code and has_blocking:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
