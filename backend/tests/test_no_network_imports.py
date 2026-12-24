"""
MailFlow stays local: the backend answers requests and never makes any.

These tests read the source of every backend module, without running it, and
fail when one imports a module that can open an outgoing connection. A new
entry in ALLOWED means mail content could leave the machine, so it needs the
owner's decision, not just a passing test.

This catches an import added by habit or by mistake. It does not catch code
that hides one, such as a module name built at run time, and it does not look
inside third-party packages.
"""

import ast
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parent.parent

NETWORK_MODULES = frozenset({
    "aiohttp",
    "ftplib",
    "http.client",
    "httpx",
    "imaplib",
    "poplib",
    "requests",
    "smtplib",
    "socket",
    "urllib.request",
    "urllib3",
    "xmlrpc.client",
})

# (file, module) -> the only names of that module the file may use. Both socket
# functions convert between the text and byte forms of an IPv4 address. Neither
# opens a socket or looks up a name.
ALLOWED = {
    ("heuristics/lookalike.py", "socket"): {"inet_aton", "inet_ntoa"},
}


def backend_sources():
    """The files that ship: main.py and everything in heuristics/, but not the
    tests or a virtual environment inside backend/."""
    files = {}
    for path in BACKEND_DIR.rglob("*.py"):
        relative = path.relative_to(BACKEND_DIR)
        folders = relative.parts[:-1]
        if any(f in ("tests", "venv", "site-packages") or f.startswith(".") for f in folders):
            continue
        files[relative.as_posix()] = path.read_text(encoding="utf-8")
    return files


def _network_module(name):
    """The entry of NETWORK_MODULES that `name` is or is inside of, or None."""
    parts = name.split(".")
    for end in range(1, len(parts) + 1):
        if ".".join(parts[:end]) in NETWORK_MODULES:
            return ".".join(parts[:end])
    return None


def network_imports(source):
    """The network modules `source` imports, at any depth and in any form."""
    names = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            names += [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            # "from urllib import request" imports urllib.request.
            names += [f"{node.module}.{alias.name}" for alias in node.names]
        elif isinstance(node, ast.Call) and node.args:
            called = getattr(node.func, "attr", getattr(node.func, "id", None))
            target = node.args[0]
            if (
                called in ("import_module", "__import__")
                and isinstance(target, ast.Constant)
                and isinstance(target.value, str)
            ):
                names.append(target.value)
    return {found for found in map(_network_module, names) if found}


def names_used_from(source, module):
    """What `source` uses of the top-level `module`. A use that is not a plain
    `module.name`, such as getattr(module, ...), is reported as "<module>"."""
    tree = ast.parse(source)
    bound = set()
    used = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            bound |= {a.asname or a.name for a in node.names if a.name == module}
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module == module:
            used |= {a.name for a in node.names}

    through_attribute = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            if node.value.id in bound:
                used.add(node.attr)
                through_attribute.add(node.value)
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in bound and node not in through_attribute:
            used.add("<module>")
    return used


def test_the_scan_covers_the_shipped_modules():
    """An empty or partial file list would make the tests below pass for
    nothing."""
    files = backend_sources()
    assert {"main.py", "heuristics/pipeline.py", "heuristics/lookalike.py"} <= set(files)
    assert not any(name.startswith("tests/") for name in files)


def test_no_backend_module_imports_a_network_client():
    found = {
        (name, module)
        for name, source in backend_sources().items()
        for module in network_imports(source)
    }
    unexpected = sorted(found - set(ALLOWED))
    assert not unexpected, f"network imports outside the allowlist: {unexpected}"
    unused = sorted(set(ALLOWED) - found)
    assert not unused, f"allowlist entries no longer needed, take them out: {unused}"


@pytest.mark.parametrize("name,module", ALLOWED, ids=lambda value: value)
def test_an_allowed_module_is_used_only_for_the_allowed_names(name, module):
    used = names_used_from(backend_sources()[name], module)
    extra = sorted(used - ALLOWED[name, module])
    assert not extra, f"{name} uses more of {module} than allowed: {extra}"


@pytest.mark.parametrize(
    "source,module",
    [
        ("import requests", "requests"),
        ("import httpx as h", "httpx"),
        ("import json, smtplib", "smtplib"),
        ("import urllib.request", "urllib.request"),
        ("from urllib import parse, request", "urllib.request"),
        ("from urllib.request import urlopen", "urllib.request"),
        ("from aiohttp.client import ClientSession", "aiohttp"),
        ("from http import client", "http.client"),
        ("def send():\n    import socket", "socket"),
        ("try:\n    import requests\nexcept ImportError:\n    pass", "requests"),
        ("import importlib\nimportlib.import_module('requests')", "requests"),
        ("__import__('socket')", "socket"),
    ],
)
def test_every_form_of_import_is_found(source, module):
    assert network_imports(source) == {module}


@pytest.mark.parametrize(
    "source",
    [
        "from urllib.parse import quote, urlsplit",
        "import urllib.parse",
        "from http import HTTPStatus",
        "from .requests import helper",
        "import requests_like_name",
        "from fastapi import Request",
        "text = 'import socket'",
    ],
)
def test_harmless_imports_are_not_reported(source):
    assert network_imports(source) == set()


@pytest.mark.parametrize(
    "source,used",
    [
        ("import socket\nsocket.inet_aton('127.0.0.1')", {"inet_aton"}),
        ("import socket as s\ns.create_connection(address)", {"create_connection"}),
        ("from socket import gethostbyname", {"gethostbyname"}),
        ("import socket\ngetattr(socket, name)", {"<module>"}),
        ("import socket\ns = socket\ns.socket()", {"<module>"}),
    ],
)
def test_uses_of_an_allowed_module_are_found(source, used):
    assert names_used_from(source, "socket") == used
