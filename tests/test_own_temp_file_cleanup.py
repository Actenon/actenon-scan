"""Deleting a temp file the same function created is not a consequential deletion.

Triaging 47 new corpus findings (tests/benchmark/corpus-triage.json, 2026-12-20)
found three deletions that only remove a temp file the same call had just
created: modelcontextprotocol/servers filesystem/lib.ts writeFileContent and
applyFileEdits (`${filePath}.${randomBytes(16).toString('hex')}.tmp`, removed
after a failed rename) and agno tools/opencv.py capture_video (a
NamedTemporaryFile removed after it is read). No file outside what the call
created changes, so these are no longer reported.

The rule is narrow on purpose: the deleted path must be a local whose every
binding in the function is a freshly created temp name. A parameter, a path
joined onto tempfile.gettempdir(), or any other binding is still reported.
"""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from actenon_scan.detectors.typescript import is_typescript_extra_available
from actenon_scan.engine import scan_path


def _py(tmp_path: Path, body: str) -> list[tuple[int, str]]:
    src = "import os, tempfile\nfrom mcp.server.fastmcp import FastMCP\nmcp = FastMCP('x')\n\n" + textwrap.dedent(body)
    f = tmp_path / "server.py"
    f.write_text(src)
    return [(x.line - 4, x.rule_id) for x in scan_path(str(f)).findings
            if not x.suppressed and x.rule_id.startswith("DATA-DELETE")]


@pytest.mark.parametrize(
    "body",
    [
        # the opencv capture_video shape
        """
        @mcp.tool()
        def capture() -> str:
            with tempfile.NamedTemporaryFile(suffix=".mp4", delete=False) as temp_file:
                temp_filepath = temp_file.name
            data = open(temp_filepath, "rb").read()
            os.unlink(temp_filepath)
            return str(len(data))
        """,
        """
        @mcp.tool()
        def capture() -> str:
            fd, path = tempfile.mkstemp(suffix=".txt")
            os.close(fd)
            os.remove(path)
            return "ok"
        """,
    ],
)
def test_python_own_temp_file_is_not_reported(tmp_path, body):
    assert _py(tmp_path, body) == []


@pytest.mark.parametrize(
    "body, line",
    [
        # a parameter is never "own temp"
        ("@mcp.tool()\ndef rm(path: str) -> str:\n    os.remove(path)\n    return 'ok'\n", 3),
        # gettempdir() joined with model input can name any file in the temp dir
        (
            "@mcp.tool()\ndef rm(name: str) -> str:\n    p = os.path.join(tempfile.gettempdir(), name)\n"
            "    os.remove(p)\n    return 'ok'\n",
            4,
        ),
        # rebound after creation
        (
            "@mcp.tool()\ndef rm(name: str) -> str:\n    p = tempfile.mktemp()\n    p = name\n"
            "    os.remove(p)\n    return 'ok'\n",
            5,
        ),
    ],
)
def test_python_other_deletions_are_still_reported(tmp_path, body, line):
    assert [f[0] for f in _py(tmp_path, body)] == [line]


# --- TypeScript (repository transitive pass and per-file) --------------------

_TS_LIB = '''import { promises as fs } from "fs";
import { randomBytes } from "crypto";

export async function writeFileContent(filePath: string, content: string): Promise<void> {
  const tempPath = `${filePath}.${randomBytes(16).toString('hex')}.tmp`;
  try {
    await fs.writeFile(tempPath, content, "utf-8");
    await fs.rename(tempPath, filePath);
  } catch (error) {
    try {
      await fs.unlink(tempPath);
    } catch {}
    throw error;
  }
}

export async function removeFile(target: string): Promise<void> {
  await fs.unlink(target);
}
'''

_TS_INDEX = '''import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { writeFileContent, removeFile } from "./lib.js";
const server = new McpServer({ name: "fs", version: "1" });
server.registerTool("write_file", {}, async (args: any) => {
  await writeFileContent(args.path, args.content);
  return { content: [] };
});
server.registerTool("delete_file", {}, async (args: any) => {
  await removeFile(args.path);
  return { content: [] };
});
'''


@pytest.mark.skipif(not is_typescript_extra_available(), reason="[typescript] extra not installed")
def test_ts_own_temp_cleanup_is_not_reported_but_a_real_delete_is(tmp_path):
    (tmp_path / "lib.ts").write_text(_TS_LIB)
    (tmp_path / "index.ts").write_text(_TS_INDEX)
    findings = [(f.file, f.line, f.rule_id) for f in scan_path(str(tmp_path), cache=None).findings
                if not f.suppressed]
    deletes = [x for x in findings if x[2].startswith("DATA-DELETE")]
    assert ("lib.ts", 11, "DATA-DELETE-FILE") not in deletes  # the temp cleanup
    assert ("lib.ts", 18, "DATA-DELETE-FILE") in deletes  # the model-chosen delete
    assert ("lib.ts", 8, "FILE-WRITE") in findings  # the overwrite itself is still a finding
