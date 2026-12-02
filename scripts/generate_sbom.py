#!/usr/bin/env python3
"""
Deterministic SBOM Generator & Verifier (CycloneDX 1.5, SPDX 2.3, SBOM.md, Signed Manifest).
Reads resolved versions and hashes directly from requirements.lock, Cargo.lock, and go.mod.
"""

import argparse
import hashlib
import json
import os
import re
import sys
import tomllib
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.core.security import sign_payload_ecdsa_p256, verify_payload_ecdsa_p256


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def parse_requirements_lock(lock_path: Path) -> List[Dict[str, Any]]:
    if not lock_path.is_file():
        raise FileNotFoundError(f"Missing Python lockfile: {lock_path}")
    raw = lock_path.read_text(encoding="utf-8")
    joined = raw.replace("\\\n", " ")
    packages: List[Dict[str, Any]] = []
    for line in joined.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^([A-Za-z0-9._-]+)==([^\s\\]+)(.*)$", line)
        if not m:
            continue
        name, version, rest = m.group(1), m.group(2), m.group(3)
        if version.lower() == "latest":
            raise ValueError(f"Unpinned 'latest' version found in {lock_path} for {name}")
        hashes = re.findall(r"--hash=sha256:([a-fA-F0-9]{64})", rest)
        if not hashes:
            raise ValueError(f"Missing sha256 hash in {lock_path} for {name}=={version}")
        packages.append({
            "name": name,
            "version": version,
            "ecosystem": "pypi",
            "purl": f"pkg:pypi/{name.lower()}@{version}",
            "sha256_hashes": sorted(set(h.lower() for h in hashes)),
            "manifest": "requirements.lock",
        })
    if not packages:
        raise ValueError(f"No pinned packages parsed from {lock_path}")
    return packages


def parse_cargo_lock(cargo_lock_path: Path) -> List[Dict[str, Any]]:
    if not cargo_lock_path.is_file():
        raise FileNotFoundError(f"Missing Cargo.lock: {cargo_lock_path}")
    data = tomllib.loads(cargo_lock_path.read_text(encoding="utf-8"))
    packages: List[Dict[str, Any]] = []
    for pkg in data.get("package", []):
        name = str(pkg["name"])
        version = str(pkg["version"])
        checksum = str(pkg.get("checksum", "")).strip()
        packages.append({
            "name": name,
            "version": version,
            "ecosystem": "cargo",
            "purl": f"pkg:cargo/{name}@{version}",
            "sha256_hashes": [checksum] if checksum else [],
            "manifest": "engines/web_spider/Cargo.lock",
        })
    return packages


def parse_go_mod(go_mod_path: Path) -> Dict[str, Any]:
    if not go_mod_path.is_file():
        raise FileNotFoundError(f"Missing go.mod: {go_mod_path}")
    text = go_mod_path.read_text(encoding="utf-8")
    mod_match = re.search(r"(?m)^module\s+(\S+)", text)
    go_match = re.search(r"(?m)^go\s+(\S+)", text)
    module_name = mod_match.group(1) if mod_match else "surface_graph"
    go_ver = go_match.group(1) if go_match else "unknown"
    return {
        "name": module_name,
        "version": f"go-{go_ver}",
        "go_toolchain_directive": go_ver,
        "ecosystem": "golang",
        "purl": f"pkg:golang/{module_name}@go-{go_ver}",
        "sha256_hashes": [_sha256_file(go_mod_path)],
        "manifest": "engines/surface_graph/go.mod",
    }


def collect_artifact_digests(repo_root: Path) -> Dict[str, str]:
    targets = [
        "blackroute_web.py",
        "requirements.txt",
        "requirements.lock",
        "engines/web_spider/Cargo.toml",
        "engines/web_spider/Cargo.lock",
        "engines/surface_graph/go.mod",
        "engines/surface_graph/main.go",
        "bin/web_spider",
        "bin/surface_graph",
    ]
    digests: Dict[str, str] = {}
    for rel in targets:
        p = repo_root / rel
        if p.is_file() and not p.is_symlink():
            digests[rel] = _sha256_file(p)
    return digests


def build_sboms(repo_root: Path) -> Dict[str, Any]:
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    py_pkgs = parse_requirements_lock(repo_root / "requirements.lock")
    rust_pkgs = parse_cargo_lock(repo_root / "engines/web_spider/Cargo.lock")
    go_root = parse_go_mod(repo_root / "engines/surface_graph/go.mod")
    all_components = rust_pkgs + [go_root] + py_pkgs
    artifact_digests = collect_artifact_digests(repo_root)

    serial_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"blackroute-web:{artifact_digests.get('requirements.lock', '')}:{artifact_digests.get('engines/web_spider/Cargo.lock', '')}"))

    cdx_components = []
    cdx_deps = []
    root_ref = "pkg:generic/cybernest/BlackRoute-Web@1.0.0"

    for comp in all_components:
        c_obj: Dict[str, Any] = {
            "type": "library" if comp["name"] not in ("web_spider", "surface_graph") else "application",
            "bom-ref": comp["purl"],
            "name": comp["name"],
            "version": comp["version"],
            "purl": comp["purl"],
            "properties": [
                {"name": "blackroute:ecosystem", "value": comp["ecosystem"]},
                {"name": "blackroute:source_manifest", "value": comp["manifest"]},
            ],
        }
        if comp["sha256_hashes"]:
            c_obj["hashes"] = [{"alg": "SHA-256", "content": comp["sha256_hashes"][0]}]
        cdx_components.append(c_obj)
        cdx_deps.append(comp["purl"])

    cyclonedx = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{serial_uuid}",
        "version": 1,
        "metadata": {
            "timestamp": now_iso,
            "tools": [{"vendor": "CyberNest Labs", "name": "scripts/generate_sbom.py", "version": "2.0.0"}],
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": "BlackRoute-Web",
                "version": "1.0.0",
                "purl": root_ref,
            },
            "properties": [
                {"name": "blackroute:fips_140_3_status", "value": "NOT_VALIDATED"},
                {"name": "blackroute:cmmc_status", "value": "NOT_ASSESSED"},
                {"name": "blackroute:fedramp_status", "value": "NOT_AUTHORIZED"},
            ],
        },
        "components": cdx_components,
        "dependencies": [{"ref": root_ref, "dependsOn": cdx_deps}],
    }

    spdx_packages = [
        {
            "name": "BlackRoute-Web",
            "SPDXID": "SPDXRef-RootApplication",
            "versionInfo": "1.0.0",
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "externalRefs": [
                {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": root_ref}
            ],
        }
    ]
    spdx_relationships = []
    for idx, comp in enumerate(all_components, start=1):
        spdx_id = f"SPDXRef-Package-{idx:04d}"
        pkg_obj: Dict[str, Any] = {
            "name": comp["name"],
            "SPDXID": spdx_id,
            "versionInfo": comp["version"],
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "externalRefs": [
                {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": comp["purl"]}
            ],
        }
        if comp["sha256_hashes"]:
            pkg_obj["checksums"] = [{"algorithm": "SHA256", "checksumValue": comp["sha256_hashes"][0]}]
        spdx_packages.append(pkg_obj)
        spdx_relationships.append({
            "spdxElementId": "SPDXRef-RootApplication",
            "relationshipType": "DEPENDS_ON",
            "relatedSpdxElement": spdx_id,
        })

    spdx = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "BlackRoute-Web-SBOM",
        "documentNamespace": f"https://cybernest.internal/spdx/BlackRoute-Web/{serial_uuid}",
        "creationInfo": {
            "created": now_iso,
            "creators": ["Tool: BlackRoute-Web-generate_sbom-2.0.0"],
            "licenseListVersion": "3.22",
        },
        "packages": spdx_packages,
        "relationships": spdx_relationships,
    }

    md_lines = [
        "# SOFTWARE BILL OF MATERIALS (SBOM) // BLACKROUTE-WEB",
        "",
        "## 1. Attestation & Build Provenance Metadata",
        "",
        "| Metadata Field | Measured Value |",
        "| :--- | :--- |",
        "| **Application** | `BlackRoute-Web` |",
        f"| **SBOM Serial UUID** | `urn:uuid:{serial_uuid}` |",
        f"| **Generated (UTC)** | `{now_iso}` |",
        "| **Machine Formats** | `SBOM.cyclonedx.json` (CycloneDX 1.5), `SBOM.spdx.json` (SPDX 2.3) |",
        "| **Python Dependency Lock** | `requirements.lock` (`--require-hashes`) |",
        "| **Rust Dependency Lock** | `engines/web_spider/Cargo.lock` (`--locked`) |",
        "| **Go Module Manifest** | `engines/surface_graph/go.mod` |",
        "| **FIPS 140-3 Validation** | `NOT_VALIDATED` (No CMVP-validated module claimed) |",
        "| **CMMC / FedRAMP Posture** | `NOT_ASSESSED / NOT_AUTHORIZED` (Pending independent assessment) |",
        "",
        "## 2. Pinned Component Inventory",
        "",
        "| # | Component | Version | Ecosystem | Source Manifest | SHA-256 (Primary) |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for idx, comp in enumerate(all_components, start=1):
        digest_short = comp["sha256_hashes"][0][:16] + "..." if comp["sha256_hashes"] else "N/A"
        md_lines.append(
            f"| `{idx:03d}` | `{comp['name']}` | `{comp['version']}` | `{comp['ecosystem']}` | `{comp['manifest']}` | `{digest_short}` |"
        )
    md_lines.extend([
        "",
        "## 3. Tracked Build & Source Digests",
        "",
        "| Artifact | SHA-256 |",
        "| :--- | :--- |",
    ])
    for rel, dig in sorted(artifact_digests.items()):
        md_lines.append(f"| `{rel}` | `{dig}` |")

    return {
        "cyclonedx": cyclonedx,
        "spdx": spdx,
        "markdown": "\n".join(md_lines) + "\n",
        "artifact_digests": artifact_digests,
        "generated_at_utc": now_iso,
        "serial_uuid": serial_uuid,
    }


def write_and_sign_sboms(repo_root: Path) -> Dict[str, Any]:
    bundle = build_sboms(repo_root)
    cdx_path = repo_root / "SBOM.cyclonedx.json"
    spdx_path = repo_root / "SBOM.spdx.json"
    md_path = repo_root / "SBOM.md"
    manifest_path = repo_root / "SBOM.manifest.json"

    cdx_path.write_text(json.dumps(bundle["cyclonedx"], indent=2) + "\n", encoding="utf-8")
    spdx_path.write_text(json.dumps(bundle["spdx"], indent=2) + "\n", encoding="utf-8")
    md_path.write_text(bundle["markdown"], encoding="utf-8")

    sbom_file_hashes = {
        "SBOM.cyclonedx.json": _sha256_file(cdx_path),
        "SBOM.spdx.json": _sha256_file(spdx_path),
        "SBOM.md": _sha256_file(md_path),
    }
    manifest_core = {
        "serial_uuid": bundle["serial_uuid"],
        "generated_at_utc": bundle["generated_at_utc"],
        "sbom_files": sbom_file_hashes,
        "tracked_artifacts": bundle["artifact_digests"],
    }
    sig = sign_payload_ecdsa_p256(
        json.dumps(manifest_core, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    manifest = {**manifest_core, "signature": sig}
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest


def verify_sboms(repo_root: Path) -> List[str]:
    errors: List[str] = []
    for fname in ("SBOM.cyclonedx.json", "SBOM.spdx.json", "SBOM.md", "SBOM.manifest.json"):
        p = repo_root / fname
        if p.is_symlink() or not p.is_file():
            errors.append(f"Missing or symlinked SBOM file: {fname}")
    if errors:
        return errors

    cdx = json.loads((repo_root / "SBOM.cyclonedx.json").read_text(encoding="utf-8"))
    spdx = json.loads((repo_root / "SBOM.spdx.json").read_text(encoding="utf-8"))
    md_text = (repo_root / "SBOM.md").read_text(encoding="utf-8")
    manifest = json.loads((repo_root / "SBOM.manifest.json").read_text(encoding="utf-8"))

    if cdx.get("bomFormat") != "CycloneDX" or not cdx.get("components"):
        errors.append("Invalid CycloneDX structure")
    if spdx.get("spdxVersion") != "SPDX-2.3" or not spdx.get("packages"):
        errors.append("Invalid SPDX structure")

    for comp in cdx.get("components", []):
        if str(comp.get("version", "")).lower() == "latest":
            errors.append(f"CycloneDX component {comp.get('name')} has 'latest' version")
    for pkg in spdx.get("packages", []):
        if str(pkg.get("versionInfo", "")).lower() == "latest":
            errors.append(f"SPDX package {pkg.get('name')} has 'latest' version")
    if "@latest" in md_text or "`latest`" in md_text:
        errors.append("SBOM.md contains 'latest' version marker")

    py_pkgs = parse_requirements_lock(repo_root / "requirements.lock")
    cdx_versions = {(c.get("name", "").lower(), c.get("version")) for c in cdx.get("components", [])}
    for py in py_pkgs:
        if (py["name"].lower(), py["version"]) not in cdx_versions:
            errors.append(f"Pinned requirement {py['name']}=={py['version']} missing from CycloneDX SBOM")

    for rel, expected_hash in manifest.get("sbom_files", {}).items():
        p = repo_root / rel
        if not p.is_file() or _sha256_file(p) != expected_hash:
            errors.append(f"SBOM file digest mismatch for {rel}")

    for rel, expected_hash in manifest.get("tracked_artifacts", {}).items():
        p = repo_root / rel
        if p.is_file() and _sha256_file(p) != expected_hash:
            errors.append(f"Tracked artifact digest mismatch for {rel}")

    sig = manifest.get("signature", {})
    manifest_core = {
        "serial_uuid": manifest.get("serial_uuid"),
        "generated_at_utc": manifest.get("generated_at_utc"),
        "sbom_files": manifest.get("sbom_files"),
        "tracked_artifacts": manifest.get("tracked_artifacts"),
    }
    payload = json.dumps(manifest_core, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if not verify_payload_ecdsa_p256(payload, sig.get("signature_hex", ""), sig.get("public_key_pem", "")):
        errors.append("SBOM.manifest.json ECDSA-P256 signature verification failed")

    trusted_sha = os.environ.get("BLACKROUTE_SBOM_TRUSTED_KEY_SHA256", "").strip().lower()
    if trusted_sha:
        actual_sha = hashlib.sha256(sig.get("public_key_pem", "").encode("utf-8")).hexdigest().lower()
        if actual_sha != trusted_sha:
            errors.append("SBOM signer key does not match BLACKROUTE_SBOM_TRUSTED_KEY_SHA256")

    return errors


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Generate and verify BlackRoute-Web CycloneDX/SPDX SBOMs.")
    parser.add_argument("--repo", default=str(ROOT_DIR), help="Repository root path")
    parser.add_argument("--verify", action="store_true", help="Verify SBOMs, digests, and manifest signature")
    args = parser.parse_args(argv)

    repo_root = Path(args.repo).resolve()
    if args.verify:
        errs = verify_sboms(repo_root)
        if errs:
            for e in errs:
                print(f"[SBOM VERIFY FAIL] {e}", file=sys.stderr)
            return 1
        print("[SBOM VERIFY OK] CycloneDX, SPDX, SBOM.md, digests, and ECDSA-P256 signature verified.")
        return 0

    manifest = write_and_sign_sboms(repo_root)
    print(f"[SBOM GENERATED] serial={manifest['serial_uuid']} key_id={manifest['signature']['key_id']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
