"""Exec and file sinks are HIGH only when their target derives from a parameter.

EXEC-SHELL, EXEC-CODE, FILE-WRITE, FILE-OPEN-WRITE, DATA-DELETE-OS and
DATA-DELETE-FILE were HIGH for every match in a tool file, so `subprocess.run(
["pbpaste"])`, a command read from an environment variable, and a write to a
hash-named cache file were HIGH alongside `os.remove(<model-chosen path>)`.
In a 100-repository corpus study (studies/mcp-agent-top100) that made 6 of 17
false positives in a 25-finding precision audit.

They now start at MEDIUM and escalate to HIGH (escalate_when type
"derives_from_param") when the command, code or path argument, or the
receiver for Path methods, derives from a parameter of the enclosing
function, following local assignments, loops, `with ... as` and calls. A hash
digest ends the flow. This is the same rule COVERAGE.md already states for
repository mutations: severity is bound to whether the target is caller-
controlled.
"""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from actenon_scan.engine import scan_path


def _severities(tmp_path: Path, body: str) -> dict[int, tuple[str, str]]:
    src = "from mcp.server.fastmcp import FastMCP\nimport os, subprocess, shutil, hashlib, json\nfrom pathlib import Path\nmcp = FastMCP('x')\n\n"
    src += textwrap.dedent(body)
    f = tmp_path / "server.py"
    f.write_text(src)
    result = scan_path(str(f))
    offset = 5  # header lines above the body
    return {x.line - offset: (x.rule_id, x.severity) for x in result.findings if not x.suppressed}


@pytest.mark.parametrize(
    "body, line, rule",
    [
        ("@mcp.tool()\ndef t(path: str) -> str:\n    os.remove(path)\n", 3, "DATA-DELETE-OS"),
        ("@mcp.tool()\ndef t(code: str) -> str:\n    exec(code)\n", 3, "EXEC-CODE"),
        ("@mcp.tool()\ndef t(app: str) -> str:\n    subprocess.run(['open', '-a', app])\n", 3, "EXEC-SHELL"),
        ("@mcp.tool()\ndef t(path: str, data: str) -> str:\n    open(path, 'w').write(data)\n", 3, "FILE-OPEN-WRITE"),
        # receiver flow (an inline `Path(path).write_text(...)` is not matched at all
        # today, at any severity; that is a separate detection gap)
        ("@mcp.tool()\ndef t(path: str, data: str) -> str:\n    p = Path(path)\n    p.write_text(data)\n", 4, "FILE-WRITE"),
        # through a local and a helper call (the SuperAGI delete_file shape)
        (
            "@mcp.tool()\ndef t(name: str) -> str:\n    target = os.path.join('/srv', name)\n    os.remove(target)\n",
            4,
            "DATA-DELETE-OS",
        ),
        # through a loop target
        (
            "@mcp.tool()\ndef t(paths: list) -> str:\n    for p in paths:\n        os.remove(p)\n",
            4,
            "DATA-DELETE-OS",
        ),
    ],
)
def test_param_derived_target_is_high(tmp_path, body, line, rule):
    assert _severities(tmp_path, body)[line] == (rule, "high")


@pytest.mark.parametrize(
    "body, line, rule",
    [
        # constant argv
        ("@mcp.tool()\ndef t() -> str:\n    return subprocess.run(['pbpaste'], capture_output=True).stdout\n", 3, "EXEC-SHELL"),
        # command from the environment; the tool argument is never used in it
        (
            "@mcp.tool()\ndef t(query: str) -> str:\n    exe = os.getenv('DBT')\n    subprocess.run([exe, 'compile'])\n",
            4,
            "EXEC-SHELL",
        ),
        # fixed path, model-written content: the path is what FILE-OPEN-WRITE grades
        ("@mcp.tool()\ndef t(data: str) -> str:\n    open('out.txt', 'w').write(data)\n", 3, "FILE-OPEN-WRITE"),
        # a hash digest ends the flow
        (
            "@mcp.tool()\ndef t(rows: list) -> str:\n"
            "    name = hashlib.sha256(json.dumps(rows).encode()).hexdigest()\n"
            "    open(os.path.join('/cache', name + '.json'), 'w').write('x')\n",
            4,
            "FILE-OPEN-WRITE",
        ),
        # the parameter only reaches stdin data, not the command
        (
            "@mcp.tool()\ndef t(text: str) -> str:\n    subprocess.run(['pbcopy'], input=text, text=True)\n",
            3,
            "EXEC-SHELL",
        ),
    ],
)
def test_target_not_derived_from_a_param_is_medium(tmp_path, body, line, rule):
    assert _severities(tmp_path, body)[line] == (rule, "medium")
