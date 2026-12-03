"""Repository hygiene and public-surface smoke tests."""

from __future__ import annotations

from pathlib import Path

import mail_oracle
from mail_oracle.cli import build_parser

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_required_files_exist():
    for rel in ("README.md", "LICENSE", "pyproject.toml", "docs/architecture.md", "examples/demo.py"):
        assert (REPO_ROOT / rel).is_file(), f"missing {rel}"


def test_version_is_set():
    assert mail_oracle.__version__


def test_public_api_imports():
    for name in mail_oracle.__all__:
        assert hasattr(mail_oracle, name), f"missing public name {name}"


def test_cli_parser_builds_and_has_required_subcommands():
    parser = build_parser()
    ns = parser.parse_args(["dns", "acme.example", "--timeout", "2"])
    assert ns.command == "dns"
    assert ns.domain == "acme.example"
    ns = parser.parse_args(["infer-pattern", "--input", "request.json"])
    assert ns.command == "infer-pattern"
    ns = parser.parse_args(["audit", "--input", "contacts.json"])
    assert ns.command == "audit"


def test_no_proprietary_or_secret_markers_in_source():
    # Terms are assembled from fragments so this test file never contains the
    # literal marker it is checking for.
    banned = (
        "full" + "bay",
        "rent" + "vine",
        "service" + "core",
        "breeze" + "way",
        "safety" + "chain",
        "boost" + "lingo",
        "floor" + "zap",
        "pro" + "shop",
        "at" + "ico",
        "rebarhq" + ".ai",
    )
    for path in (REPO_ROOT).rglob("*.py"):
        if ".git" in path.parts or "__pycache__" in path.parts:
            continue
        lowered = path.read_text(encoding="utf-8").lower()
        for term in banned:
            assert term not in lowered, f"proprietary term {term[:2]}... in {path}"
