"""Repository hygiene and public-surface smoke tests."""

from __future__ import annotations

import re
from pathlib import Path

import mail_oracle
from mail_oracle.cli import build_parser

REPO_ROOT = Path(__file__).resolve().parent.parent

_LOCAL_HOME_PATH_RE = re.compile(r"(?:/Users/[A-Za-z0-9._-]+/|C:\\Users\\[A-Za-z0-9._-]+\\)")
_SECRET_PATTERNS = (
    re.compile(r"sk" + r"-or-v1-[A-Za-z0-9]{16,}"),
    re.compile(r"sk" + r"-(?:proj|ant)-[A-Za-z0-9_-]{16,}"),
    re.compile(r"\b(?:AK" + r"IA|AS" + r"IA)[0-9A-Z]{16}\b"),
    re.compile(r"\bghp" + r"_[A-Za-z0-9]{20,}\b"),
    re.compile("-----BEGIN " + r"(?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile("postgres" + r"ql://[^\s\"']+:[^\s\"']+@"),
)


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


def test_no_secret_markers_or_local_paths_in_source():
    skip_dirs = {
        ".git",
        "__pycache__",
        ".venv",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "build",
        "dist",
    }
    for path in REPO_ROOT.rglob("*.py"):
        if any(part in skip_dirs for part in path.parts) or path.name == "test_repo_hygiene.py":
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        assert not _LOCAL_HOME_PATH_RE.search(text), f"local home path in {path}"
        for pat in _SECRET_PATTERNS:
            assert not pat.search(text), f"secret marker {pat.pattern} in {path}"
