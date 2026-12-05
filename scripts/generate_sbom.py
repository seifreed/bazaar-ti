#!/usr/bin/env python3
"""Generate and enrich the runtime CycloneDX SBOM from a pip install report."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from urllib.parse import quote

CONTACT = "mriverolopez@gmail.com"
REPOSITORY = "https://github.com/seifreed/bazaar-ti"
ROOT_REF = "root-component"


def canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def distributions(report: dict[str, object]) -> dict[str, dict[str, object]]:
    result: dict[str, dict[str, object]] = {}
    for item in report.get("install", []):  # type: ignore[union-attr]
        metadata = item["metadata"]
        result[canonical(metadata["name"])] = item
    return result


def _runtime_metadata(
    python: str, installed: dict[str, dict[str, object]]
) -> tuple[dict[str, dict[str, object]], str]:
    names = [
        item["metadata"]["name"]
        for item in installed.values()
        if canonical(item["metadata"]["name"]) != "bazaar-ti"
    ]
    code = (
        "import importlib.metadata as m, json, sys; "
        "print(json.dumps({'pip_version': m.version('pip'), 'packages': "
        "{n: {'author': m.metadata(n).get('Author'), "
        "'author_email': m.metadata(n).get('Author-email'), "
        "'urls': m.metadata(n).get_all('Project-URL') or [], "
        "'homepage': m.metadata(n).get('Home-page')} for n in json.loads(sys.argv[1])}}))"
    )
    result = (
        subprocess.run(  # noqa: S603 - fixed code; package names come from pip's install report
            [python, "-c", code, json.dumps(names)], check=True, capture_output=True, text=True
        )
    )
    values = json.loads(result.stdout)
    packages = {canonical(name): metadata for name, metadata in values["packages"].items()}
    return packages, values["pip_version"]


def _archive_sha256(dist: dict[str, object]) -> str:
    digest = dist["download_info"].get("archive_info", {}).get("hashes", {}).get("sha256")
    if not digest:
        raise ValueError(f"pip did not record an archive SHA-256 for {dist['metadata']['name']}")
    return digest


def _add_vcs(component: dict[str, object], package_metadata: dict[str, object]) -> None:
    urls = set()
    for entry in package_metadata.get("urls", []):
        if ":" in entry:
            label, url = entry.split(":", 1)
            if any(word in label.lower() for word in ("source", "repository", "vcs")):
                urls.add(url.strip())
    homepage = package_metadata.get("homepage")
    if homepage and "github.com/" in homepage:
        urls.add(homepage)
    references = component.setdefault("externalReferences", [])
    existing = {ref.get("url") for ref in references if ref.get("type") == "vcs"}
    references.extend({"type": "vcs", "url": url} for url in sorted(urls - existing))


def _add_package_evidence(
    component: dict[str, object], dist: dict[str, object], package_metadata: dict[str, object]
) -> None:
    component["hashes"] = [{"alg": "SHA-256", "content": _archive_sha256(dist)}]
    author = package_metadata.get("author") or ""
    author_email = package_metadata.get("author_email") or ""
    if not author and "<" in author_email:
        author = author_email.split("<", 1)[0].strip()
    if author:
        component["supplier"] = {"name": author.split("<", 1)[0].strip()}
    _add_vcs(component, package_metadata)
    licenses = component.get("licenses", [])
    ids = {x.get("license", {}).get("id") for x in licenses if x.get("license", {}).get("id")}
    component["licenses"] = [
        x
        for x in licenses
        if not any(
            x.get("license", {}).get("name", "").rsplit("(", 1)[-1].rstrip(")").replace(" ", "-")
            == spdx_id
            for spdx_id in ids
        )
    ]


def _remove_bootstrap_tools(bom: dict[str, object]) -> None:
    components = bom["components"]
    excluded = {
        item["bom-ref"] for item in components if canonical(item["name"]) in {"pip", "setuptools"}
    }
    components[:] = [item for item in components if item["bom-ref"] not in excluded]
    bom["dependencies"] = [
        {
            **item,
            **(
                {"dependsOn": [ref for ref in item["dependsOn"] if ref not in excluded]}
                if "dependsOn" in item
                else {}
            ),
        }
        for item in bom.get("dependencies", [])
        if item.get("ref") not in excluded
    ]


def _cite_hashes(bom: dict[str, object], pip_version: str) -> None:
    metadata = bom["metadata"]
    tools = metadata.setdefault("tools", {}).setdefault("components", [])
    tools.append(
        {"type": "application", "name": "pip", "version": pip_version, "bom-ref": "pip-tool"}
    )
    pointers = ["/metadata/component/hashes/0/content"]
    pointers.extend(
        f"/components/{index}/hashes/0/content" for index in range(len(bom["components"]))
    )
    bom["citations"] = [
        {
            "attributedTo": "pip-tool",
            "timestamp": metadata["timestamp"],
            "pointers": pointers,
            "note": (
                "SHA-256 values were checked against pip's install report for installed archives."
            ),
        }
    ]


def enrich(bom: dict[str, object], report: dict[str, object], wheel: Path, python: str) -> None:
    installed = distributions(report)
    _remove_bootstrap_tools(bom)
    metadata = bom["metadata"]
    root = metadata["component"]
    root_version = installed["bazaar-ti"]["metadata"]["version"]
    root_hash = _archive_sha256(installed["bazaar-ti"])
    if root_hash != hashlib.sha256(wheel.read_bytes()).hexdigest():
        raise ValueError("pip's recorded bazaar-ti wheel hash does not match the installed wheel")
    root.update(
        {
            "bom-ref": ROOT_REF,
            "version": root_version,
            "purl": f"pkg:pypi/bazaar-ti@{quote(root_version, safe='.-_')}",
            "supplier": {"name": "Marc R."},
            "hashes": [{"alg": "SHA-256", "content": root_hash}],
        }
    )
    root.setdefault("externalReferences", []).extend(
        [
            {"type": "security-contact", "url": f"mailto:{CONTACT}"},
            {"type": "advisories", "url": f"{REPOSITORY}/security/advisories"},
            {"type": "vcs", "url": REPOSITORY},
        ]
    )
    metadata["authors"] = [{"name": "Marc R.", "email": CONTACT}]
    metadata["lifecycles"] = [{"phase": "post-build"}]
    runtime_metadata, pip_version = _runtime_metadata(python, installed)
    by_ref = {
        f"{canonical(item['metadata']['name'])}=={item['metadata']['version']}": item
        for item in installed.values()
    }
    for component in bom["components"]:
        ref = component.get("bom-ref", "")
        key = f"{canonical(component['name'])}=={component['version']}"
        dist = by_ref.get(key)
        if dist is None:
            raise ValueError(f"SBOM component {ref!r} is missing from pip's install report")
        _add_package_evidence(
            component, dist, runtime_metadata.get(canonical(component["name"]), {})
        )
    bom["compositions"] = [{"aggregate": "complete", "assemblies": [ROOT_REF]}]
    _cite_hashes(bom, pip_version)


def main() -> None:
    import cyclonedx.schema as cdx_schema  # noqa: PLC0415 - optional SBOM extra
    import cyclonedx.validation as cdx_validation  # noqa: PLC0415 - optional SBOM extra

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--python", required=True, help="Python executable of the clean runtime venv"
    )
    parser.add_argument(
        "--install-report", required=True, type=Path, help="pip install --report JSON"
    )
    parser.add_argument(
        "--wheel", required=True, type=Path, help="built bazaar-ti wheel installed in that venv"
    )
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()

    generator = shutil.which("cyclonedx-py")
    if generator is None:
        raise FileNotFoundError("cyclonedx-py not found; install the project's sbom extra")
    subprocess.run(  # noqa: S603 - resolved executable and fixed arguments; paths are shell-free
        [
            generator,
            "environment",
            args.python,
            "--pyproject",
            "pyproject.toml",
            "--spec-version",
            "1.7",
            "--output-file",
            str(args.output),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    bom = json.loads(args.output.read_text())
    enrich(bom, json.loads(args.install_report.read_text()), args.wheel, args.python)
    serialized = json.dumps(bom, indent=2) + "\n"
    validation = cdx_validation.make_schemabased_validator(
        cdx_schema.OutputFormat.JSON, cdx_schema.SchemaVersion.V1_7
    ).validate_str(serialized)
    if validation:
        raise ValueError(f"CycloneDX 1.7 validation failed: {validation}")
    args.output.write_text(serialized)


if __name__ == "__main__":
    try:
        main()
    except (KeyError, OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"SBOM generation failed: {error}", file=sys.stderr)
        raise SystemExit(1) from error
