import hashlib
import json
import runpy
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest

enrich = runpy.run_path(str(Path(__file__).parents[1] / "scripts/generate_sbom.py"))["enrich"]


def _report(with_hash: bool = True) -> dict[str, object]:
    install = [
        {
            "metadata": {"name": "bazaar-ti", "version": "0.1.0"},
            "download_info": {
                "archive_info": {"hashes": {"sha256": hashlib.sha256(b"wheel").hexdigest()}}
            },
        },
        {
            "metadata": {"name": "httpx", "version": "0.29.0"},
            "download_info": {
                "archive_info": {
                    "hashes": {"sha256": "b" * 64} if with_hash else {},
                }
            },
        },
    ]
    return {"install": install}


def test_enrich_preserves_real_graph_and_adds_report_hashes(tmp_path: Path) -> None:
    bom: Any = {
        "metadata": {
            "component": {"name": "bazaar-ti", "bom-ref": "root-component"},
            "timestamp": "2026-12-05T00:00:00Z",
        },
        "components": [
            {"name": "pip", "bom-ref": "pip==26.2.2"},
            {
                "name": "httpx",
                "version": "0.29.0",
                "bom-ref": "httpx==0.29.0",
                "licenses": [
                    {"license": {"id": "BSD-3-Clause"}},
                    {"license": {"name": "BSD (BSD-3-Clause)"}},
                ],
                "externalReferences": [],
            },
        ],
        "dependencies": [
            {"ref": "root-component", "dependsOn": ["httpx==0.29.0", "pip==26.2.2"]},
            {"ref": "httpx==0.29.0"},
        ],
    }
    output = SimpleNamespace(
        stdout=json.dumps(
            {
                "pip_version": "26.2.2",
                "packages": {
                    "httpx": {
                        "author": "Tom Christie",
                        "author_email": None,
                        "urls": ["Source, https://github.com/encode/httpx"],
                        "homepage": None,
                    }
                },
            }
        )
    )
    wheel = tmp_path / "bazaar_ti.whl"
    wheel.write_bytes(b"wheel")

    with patch("subprocess.run", return_value=output):
        enrich(bom, _report(), wheel, "python")

    assert [component["name"] for component in bom["components"]] == ["httpx"]
    assert bom["components"][0]["hashes"] == [{"alg": "SHA-256", "content": "b" * 64}]
    assert bom["components"][0]["supplier"] == {"name": "Tom Christie"}
    assert {ref["type"] for ref in bom["components"][0]["externalReferences"]} == {"vcs"}
    assert bom["components"][0]["licenses"] == [{"license": {"id": "BSD-3-Clause"}}]
    assert bom["dependencies"] == [
        {"ref": "root-component", "dependsOn": ["httpx==0.29.0"]},
        {"ref": "httpx==0.29.0"},
    ]
    assert bom["metadata"]["authors"][0]["email"] == "mriverolopez@gmail.com"
    assert bom["compositions"] == [{"aggregate": "complete", "assemblies": ["root-component"]}]
    assert bom["metadata"]["tools"]["components"] == [
        {"type": "application", "name": "pip", "version": "26.2.2", "bom-ref": "pip-tool"}
    ]
    assert bom["citations"][0]["attributedTo"] == "pip-tool"
    assert bom["citations"][0]["pointers"] == [
        "/metadata/component/hashes/0/content",
        "/components/0/hashes/0/content",
    ]


def test_enrich_fails_closed_when_pip_has_no_archive_hash(tmp_path: Path) -> None:
    bom: Any = {
        "metadata": {"component": {"name": "bazaar-ti", "bom-ref": "root-component"}},
        "components": [{"name": "httpx", "version": "0.29.0", "bom-ref": "httpx==0.29.0"}],
        "dependencies": [],
    }
    output = SimpleNamespace(stdout='{"pip_version": "26.2.2", "packages": {"httpx": {}}}')
    wheel = tmp_path / "bazaar_ti.whl"
    wheel.write_bytes(b"wheel")

    with (
        patch("subprocess.run", return_value=output),
        pytest.raises(ValueError, match="did not record an archive SHA-256"),
    ):
        enrich(bom, _report(with_hash=False), wheel, "python")
