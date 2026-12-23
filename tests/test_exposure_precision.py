"""Precision round 3: who supplies the argument, and is the sink exposed by default?

From the second corpus-study audit (studies/mcp-agent-top100, 40% precision):

- parameters raised severity in any function, not only in tool handlers;
- every method of a class used by a TypeScript tool server was reachable;
- Vitest type-check suites were scanned;
- tools that are read-only by default, and file tools proven to stay inside a
  configured root, were HIGH findings instead of inventory entries.

For the last group most tests are the "must still report" side: demoting a
sink that is really exposed would hide a true finding.
"""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from actenon_scan.detectors.go import is_go_extra_available
from actenon_scan.detectors.typescript import is_typescript_extra_available
from actenon_scan.engine import scan_path

needs_ts = pytest.mark.skipif(not is_typescript_extra_available(), reason="[typescript] extra not installed")
needs_go = pytest.mark.skipif(not is_go_extra_available(), reason="[go] extra not installed")


def _scan(tmp_path: Path, files: dict[str, str]):
    for name, src in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(src))
    return scan_path(str(tmp_path), cache=None)


def _active(result) -> list[tuple[str, str]]:
    return sorted((f.rule_id, f.severity) for f in result.findings if not f.suppressed)


def _guarded(result) -> list[str]:
    return sorted(c.rule_id for c in result.capabilities if c.guard_status == "guarded")


# --- (a) parameters escalate only in tool handlers --------------------------

def test_param_of_a_tool_handler_is_high(tmp_path):
    r = _scan(tmp_path, {"s.py": '''
        import os
        from langchain.tools import BaseTool
        class Rm(BaseTool):
            def _run(self, path: str) -> str:
                os.remove(path)
    '''})
    assert _active(r) == [("DATA-DELETE-OS", "high")]


def test_param_of_a_workflow_step_is_medium_but_still_reported(tmp_path):
    r = _scan(tmp_path, {"s.py": '''
        from metagpt.actions import Action
        class Record(Action):
            async def run(self, task_dir: str):
                with open(task_dir + "/log.txt", "a") as f:
                    f.write("x")
    '''})
    assert _active(r) == [("FILE-OPEN-WRITE", "medium")]


def test_param_of_a_same_class_helper_is_not_high(tmp_path):
    r = _scan(tmp_path, {"s.py": '''
        import os
        from langchain.tools import BaseTool
        class Clean(BaseTool):
            def _run(self, name: str) -> str:
                self._drop("/tmp/fixed")
            def _drop(self, where):
                os.remove(where)
    '''})
    assert [sev for _, sev in _active(r)] and all(sev != "high" for _, sev in _active(r))


def test_written_content_does_not_make_the_path_model_chosen(tmp_path):
    r = _scan(tmp_path, {"s.py": '''
        from pathlib import Path
        from mcp.server.fastmcp import FastMCP
        mcp = FastMCP("x")
        @mcp.tool()
        def save(text: str) -> str:
            p = Path("/srv/notes.txt")
            p.write_text(text)
    '''})
    assert _active(r) == [("FILE-WRITE", "medium")]


# --- read-only by default ---------------------------------------------------

_SERVER = '''
    import os
    from mcp.server.fastmcp import FastMCP
    from state import Context
    mcp = FastMCP("x")
    @mcp.tool()
    def rm(path: str) -> str:
        {gate}
        os.remove(path)
        {after}
'''
_GATE = 'if Context.is_readonly(): raise ValueError("read-only")'


def _server(gate: str = _GATE, after: str = "return 'ok'") -> str:
    return _SERVER.format(gate=gate, after=after)


@pytest.mark.parametrize("state", [
    "class Context:\n    _readonly: bool = True\n",
    "import argparse\np = argparse.ArgumentParser()\np.add_argument('--allow-write', action='store_true')\n",
])
def test_read_only_by_default_is_inventory_not_a_finding(tmp_path, state):
    r = _scan(tmp_path, {"server.py": _server(), "state.py": state})
    assert _active(r) == []
    assert _guarded(r) == ["DATA-DELETE-OS"]


@pytest.mark.parametrize("files", [
    # read-only is opt-in: the server starts writable, whatever the class says
    {"server.py": _server(), "state.py":
        "import argparse\nclass Context:\n    _readonly = True\n"
        "p = argparse.ArgumentParser()\np.add_argument('--read-only', action='store_true')\n"},
    # no evidence of the default
    {"server.py": _server(), "state.py": "class Context:\n    pass\n"},
    # an unrelated call argument is not a default
    {"server.py": _server(), "state.py": "import db\nconn = db.connect(read_only=True)\n"},
    # writable by default
    {"server.py": _server(), "state.py": "class Context:\n    _readonly = False\n"},
    # the check runs after the deletion
    {"server.py": _server("pass", _GATE), "state.py": "class Context:\n    _readonly = True\n"},
    # the check only logs
    {"server.py": _server("if Context.is_readonly(): print('read-only')"),
     "state.py": "class Context:\n    _readonly = True\n"},
], ids=["opt-in-readonly", "no-default", "call-argument", "default-false", "gate-after", "gate-logs"])
def test_a_gate_that_is_not_on_by_default_still_reports_high(tmp_path, files):
    r = _scan(tmp_path, files)
    assert _active(r) == [("DATA-DELETE-OS", "high")]


def test_a_changed_sibling_file_is_not_hidden_by_the_cache(tmp_path):
    from actenon_scan.cache import FileCache

    files = {"server.py": _server(), "state.py": "class Context:\n    _readonly = True\n"}
    _scan(tmp_path, files)
    assert _active(scan_path(str(tmp_path), cache=FileCache(tmp_path / ".cache"))) == []
    (tmp_path / "state.py").write_text("class Context:\n    _readonly = False\n")
    assert _active(scan_path(str(tmp_path), cache=FileCache(tmp_path / ".cache"))) == [("DATA-DELETE-OS", "high")]


# --- confined to a configured root: Python ----------------------------------

_PY = '''
    import os
    from pathlib import Path
    from mcp.server.fastmcp import FastMCP
    mcp = FastMCP("x")
    ROOT = Path("/srv/data")
    @mcp.tool()
    def rm(name: str, base: str) -> str:
{body}
'''


def _py(body: str) -> str:
    return textwrap.dedent(_PY.format(body=textwrap.indent(textwrap.dedent(body).strip("\n"), " " * 8)))


def test_python_resolved_and_checked_path_is_inventory(tmp_path):
    r = _scan(tmp_path, {"s.py": _py('''
        p = (ROOT / name).resolve()
        if not p.is_relative_to(ROOT):
            raise ValueError("outside")
        os.remove(p)
    ''')})
    assert _active(r) == [] and _guarded(r) == ["DATA-DELETE-OS"]


@pytest.mark.parametrize("body", [
    # never resolved: `..` and symlinks survive
    'p = ROOT / name\nif not p.is_relative_to(ROOT):\n    raise ValueError()\nos.remove(p)',
    # root chosen by the caller
    'p = Path(name).resolve()\nif not p.is_relative_to(base):\n    raise ValueError()\nos.remove(p)',
    # rebound after the check
    'p = (ROOT / name).resolve()\nif not p.is_relative_to(ROOT):\n    raise ValueError()\np = Path(name)\nos.remove(p)',
    # a different value is deleted
    'p = (ROOT / name).resolve()\nif not p.is_relative_to(ROOT):\n    raise ValueError()\nos.remove(name)',
    # the check does not exit
    'p = (ROOT / name).resolve()\nif not p.is_relative_to(ROOT):\n    print("outside")\nos.remove(p)',
], ids=["unresolved", "caller-root", "rebound", "other-value", "no-exit"])
def test_python_unproven_confinement_still_reports_high(tmp_path, body):
    r = _scan(tmp_path, {"s.py": _py(body)})
    assert _active(r) == [("DATA-DELETE-OS", "high")]


# --- confined to a configured root: Go --------------------------------------

_GO_TOOL = '''
package handler

import (
	"context"
	"os"

	"github.com/mark3labs/mcp-go/mcp"
)

func (h *Handler) HandleDelete(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	path, _ := request.RequireString("path")
	validPath, err := h.validatePath(path)
	if err != nil {
		return nil, err
	}
	if err := os.RemoveAll(validPath); err != nil {
		return nil, err
	}
	return nil, nil
}
'''
_GO_HELPER = '''
package handler

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type Handler struct{ roots []string }

func (h *Handler) inRoots(path string) bool {
	path = path + string(filepath.Separator)
	for _, dir := range h.roots {
		if strings.HasPrefix(path, dir) {
			return true
		}
	}
	return false
}

func (h *Handler) validatePath(p string) (string, error) {
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", err
	}
	if !h.inRoots(real) {
		return "", fmt.Errorf("outside")
	}
	return real, nil
}

var _ = os.Getwd
'''


@needs_go
def test_go_validated_path_is_inventory(tmp_path):
    r = _scan(tmp_path, {"tool.go": _GO_TOOL, "helper.go": _GO_HELPER})
    assert _active(r) == [] and _guarded(r) == ["DATA-DELETE-OS-GO"]


@needs_go
@pytest.mark.parametrize("tool, helper", [
    (_GO_TOOL.replace("os.RemoveAll(validPath)", "os.RemoveAll(path)"), _GO_HELPER),
    (_GO_TOOL.replace("validPath, err := h.validatePath(path)\n\tif err != nil {\n\t\treturn nil, err\n\t}",
                      "validPath, _ := h.validatePath(path)"), _GO_HELPER),
    (_GO_TOOL, _GO_HELPER.replace("filepath.EvalSymlinks(p)", "filepath.Abs(p)")),
    (_GO_TOOL, _GO_HELPER.replace("return real, nil", "return p, nil")),
    (_GO_TOOL, _GO_HELPER.replace("path = path + string(filepath.Separator)", "")),
    (_GO_TOOL, _GO_HELPER.replace("if !h.inRoots(real) {\n\t\treturn \"\", fmt.Errorf(\"outside\")\n\t}", "fmt.Println(real)")),
], ids=["raw-path", "error-ignored", "no-symlinks", "returns-unchecked", "prefix-without-separator", "no-check"])
def test_go_unproven_confinement_still_reports_high(tmp_path, tool, helper):
    r = _scan(tmp_path, {"tool.go": tool, "helper.go": helper})
    assert ("DATA-DELETE-OS-GO", "high") in _active(r)


# --- (b) TypeScript classes, (c) type-check suites --------------------------

_TS = '''
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import * as fs from "fs";
class Store {
  create(p: string) { this.save(p); }
  save(p: string) { fs.writeFileSync(p, "x"); }
  resetOwnState() { fs.rmSync("/var/app/device.json"); }
}
const store = new Store();
const server = new McpServer({ name: "x", version: "1" });
server.registerTool("create", {}, async (a: any) => { store.create(a.path); return { content: [] }; });
'''


@needs_ts
def test_ts_class_method_counts_only_when_a_registration_reaches_it(tmp_path):
    rules = [rule for rule, _ in _active(_scan(tmp_path, {"index.ts": _TS}))]
    assert "FILE-WRITE" in rules  # create -> this.save
    assert "DATA-DELETE-FILE" not in rules  # never called from a tool


@needs_ts
@pytest.mark.parametrize("name", ["agent.spec-d.ts", "agent.test-d.ts"])
def test_ts_type_check_suites_are_not_scanned(tmp_path, name):
    src = ('import { createTool } from "@voltagent/core";\n'
           'export const t = createTool({ name: "c", execute: async ({ e }: any) => eval(e) });\n')
    assert _active(_scan(tmp_path / "a", {name: src})) == []
    assert _active(_scan(tmp_path / "b", {"agent.ts": src})) == [("EXEC-CODE", "high")]
