#!/usr/bin/env python3
"""
Generic BSI TR-03183-2 v2.1.0 CycloneDX 1.6 Enricher for B2B Software Pipelines.

Takes an input CycloneDX SBOM produced by `cdxgen`, `syft`, or `swift package generate-sbom`,
normalizes it to CycloneDX 1.6, adds mandatory BSI TR-03183-2 v2.1.0 fields
(manufacturer/creator, declared + concluded licenses, bsi:component:* properties,
SHA-512 artifact digest, dependency completeness), and outputs a compliance-ready JSON SBOM.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import uuid
from pathlib import Path
from typing import Any


def sha512_file(path: Path) -> str:
    h = hashlib.sha512()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def ensure_bsi_properties(comp: dict[str, Any], default_filename: str, is_archive: bool = False) -> None:
    props = comp.setdefault("properties", [])
    existing = {p.get("name"): p for p in props if isinstance(p, dict)}
    defaults = [
        ("bsi:component:filename", default_filename),
        ("bsi:component:executable", "executable" if comp.get("type") == "application" else "non-executable"),
        ("bsi:component:archive", "archive" if is_archive else "no archive"),
        ("bsi:component:structured", "unstructured" if is_archive else "structured"),
    ]
    for name, val in defaults:
        if name not in existing:
            props.append({"name": name, "value": val})


def ensure_dual_licenses(comp: dict[str, Any], fallback_expr: str = "NOASSERTION") -> None:
    licenses = comp.get("licenses") or []
    has_declared = False
    has_concluded = False
    normalized: list[dict[str, Any]] = []

    for entry in licenses:
        if not isinstance(entry, dict):
            continue
        if "license" in entry and isinstance(entry["license"], dict):
            ack = entry["license"].get("acknowledgement")
            if not ack:
                entry["license"]["acknowledgement"] = "declared"
                ack = "declared"
            has_declared = has_declared or ack == "declared"
            has_concluded = has_concluded or ack == "concluded"
            normalized.append(entry)
        elif "expression" in entry:
            ack = entry.get("acknowledgement")
            if not ack:
                entry["acknowledgement"] = "declared"
                ack = "declared"
            has_declared = has_declared or ack == "declared"
            has_concluded = has_concluded or ack == "concluded"
            normalized.append(entry)

    if not normalized:
        normalized.append({"expression": fallback_expr, "acknowledgement": "declared"})
        has_declared = True

    if not has_concluded:
        first = json.loads(json.dumps(normalized[0]))
        if "license" in first:
            first["license"]["acknowledgement"] = "concluded"
        else:
            first["acknowledgement"] = "concluded"
        normalized.append(first)
    if not has_declared:
        first = json.loads(json.dumps(normalized[0]))
        if "license" in first:
            first["license"]["acknowledgement"] = "declared"
        else:
            first["acknowledgement"] = "declared"
        normalized.insert(0, first)

    comp["licenses"] = normalized


def enrich(
    bom: dict[str, Any],
    manufacturer_name: str,
    manufacturer_url: str,
    manufacturer_email: str,
    product_name: str,
    product_version: str,
    artifact_path: Path | None,
) -> dict[str, Any]:
    bom["$schema"] = "http://cyclonedx.org/schema/bom-1.6.schema.json"
    bom["bomFormat"] = "CycloneDX"
    bom["specVersion"] = "1.6"
    bom.setdefault("serialNumber", f"urn:uuid:{uuid.uuid4()}")
    bom.setdefault("version", 1)

    mfr = {
        "name": manufacturer_name,
        "url": [manufacturer_url],
        "contact": [{"email": manufacturer_email}],
    }

    meta = bom.setdefault("metadata", {})
    meta["timestamp"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    meta["manufacturer"] = mfr
    meta["supplier"] = mfr
    meta["authors"] = mfr["contact"]
    meta.setdefault("lifecycles", [{"phase": "build"}])

    root = meta.setdefault("component", {})
    root.setdefault("type", "application")
    root["name"] = product_name or root.get("name") or "application"
    root["version"] = product_version or root.get("version") or "0.0.0"
    root.setdefault("bom-ref", f"pkg:generic/{root['name']}@{root['version']}")
    root.setdefault("purl", root["bom-ref"])
    root["supplier"] = mfr
    root["authors"] = mfr["contact"]
    ensure_dual_licenses(root, fallback_expr="LicenseRef-Commercial")

    if artifact_path and artifact_path.is_file():
        digest = sha512_file(artifact_path)
        hashes = [h for h in root.get("hashes", []) if h.get("alg") != "SHA-512"]
        hashes.insert(0, {"alg": "SHA-512", "content": digest})
        root["hashes"] = hashes
        ensure_bsi_properties(root, default_filename=artifact_path.name, is_archive=True)
    else:
        ensure_bsi_properties(root, default_filename=root["name"], is_archive=False)

    root_ref = root["bom-ref"]
    components = bom.setdefault("components", [])
    all_refs = [root_ref]
    for comp in components:
        cname = comp.get("name", "component")
        cver = comp.get("version") or "0.0.0"
        comp["version"] = cver
        ref = comp.get("bom-ref") or comp.get("purl") or f"pkg:generic/{cname}@{cver}"
        comp["bom-ref"] = ref
        all_refs.append(ref)
        if not comp.get("supplier"):
            comp["supplier"] = {"name": comp.get("group") or cname, "url": [manufacturer_url]}
        ensure_dual_licenses(comp, fallback_expr="NOASSERTION")
        ensure_bsi_properties(comp, default_filename=cname)

    # Ensure every component appears in dependencies[] for completeness
    deps_by_ref = {d["ref"]: set(d.get("dependsOn", [])) for d in bom.get("dependencies", []) if "ref" in d}
    deps_by_ref.setdefault(root_ref, set())
    for c in components:
        ref = c["bom-ref"]
        deps_by_ref.setdefault(ref, set())
        if not any(ref in targets for targets in deps_by_ref.values()):
            deps_by_ref[root_ref].add(ref)

    bom["dependencies"] = [
        {"ref": ref, "dependsOn": sorted(targets)}
        for ref, targets in deps_by_ref.items()
    ]
    bom["compositions"] = [
        {
            "aggregate": "complete",
            "assemblies": all_refs,
            "dependencies": all_refs,
        }
    ]
    return bom


def main() -> int:
    ap = argparse.ArgumentParser(description="Enrich a CycloneDX SBOM to BSI TR-03183-2 v2.1.0 baseline.")
    ap.add_argument("--input", required=True, help="Input CycloneDX JSON file")
    ap.add_argument("--output", required=True, help="Output enriched CycloneDX 1.6 JSON file")
    ap.add_argument("--manufacturer", required=True)
    ap.add_argument("--url", required=True)
    ap.add_argument("--email", required=True)
    ap.add_argument("--product", required=True)
    ap.add_argument("--version", required=True)
    ap.add_argument("--artifact", default=None, help="Optional release archive/binary to SHA-512 hash")
    args = ap.parse_args()

    bom = json.loads(Path(args.input).read_text(encoding="utf-8"))
    enriched = enrich(
        bom=bom,
        manufacturer_name=args.manufacturer,
        manufacturer_url=args.url,
        manufacturer_email=args.email,
        product_name=args.product,
        product_version=args.version,
        artifact_path=Path(args.artifact) if args.artifact else None,
    )
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(enriched, indent=2) + "\n", encoding="utf-8")
    print(f"Enriched CycloneDX 1.6 SBOM written to {out_path} ({len(enriched.get('components', []))} components)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
