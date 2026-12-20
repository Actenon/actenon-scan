"""TypeScript reachability reads registrations from the syntax tree, not from text.

A 100-repository corpus study (studies/mcp-agent-top100, 2026-12-20) found
that 8 of 17 false positives in a 25-finding precision audit came from text
matching in the TypeScript reachability checks:

  - a function was "registered" when its name and the word `registerTool`
    both appeared anywhere in the file, which is true of every function in a
    tool server, including its own lock-file helpers;
  - a comment naming `@modelcontextprotocol/sdk` made a CLI command a handler;
  - a parameter typed `execute: (fixture: T) => Promise<string>` matched the
    Vercel `execute:` handler signal;
  - a module-level sink in one `if` branch was reachable because another
    branch of the same file called `setRequestHandler`.

The cases below pin each of those negatives and the handler shapes that must
still be found.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from actenon_scan.detectors.typescript import is_typescript_extra_available

pytestmark = pytest.mark.skipif(
    not is_typescript_extra_available(),
    reason="[typescript] extra not installed",
)


def _scan_ts(source: str, name: str = "mod.ts") -> list:
    from actenon_scan.detectors.typescript import analyze_typescript_file

    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / name
        p.write_text(source)
        findings, errors = analyze_typescript_file(p)
        assert not errors, errors
        return [(f.line, f.rule_id) for f in findings]


# ---------------------------------------------------------------------------
# Negative: text that is not a registration
# ---------------------------------------------------------------------------

def test_helper_in_a_tool_server_is_not_a_handler_by_name_alone():
    source = '''import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { unlinkSync } from "node:fs";
const server = new McpServer({ name: "x", version: "1" });
function dropGuard(guardPath: string): void {
  unlinkSync(guardPath);
}
server.registerTool("read", {}, async () => ({ content: [] }));
'''
    assert _scan_ts(source) == []


def test_registration_word_in_a_comment_does_not_count():
    source = '''import { spawnSync } from "node:child_process";
/** Rule: never call `server.registerTool()` with a raw schema. */
function runRule(pattern: string) {
  return spawnSync("git", ["grep", "-nE", pattern]);
}
const findings = ["a"].flatMap(runRule);
'''
    assert _scan_ts(source) == []


def test_sdk_name_in_a_comment_inside_the_function_does_not_count():
    source = '''import { spawn } from "node:child_process";
export async function run(spec: string) {
  // the inspector bundles the legacy `@modelcontextprotocol/sdk` client
  return spawn("npx", ["@modelcontextprotocol/inspector", spec], { shell: true });
}
'''
    assert _scan_ts(source) == []


def test_parameter_typed_as_an_execute_callback_is_not_a_handler():
    source = '''import { rm } from "node:fs/promises";
export async function withFixture(
  command: string,
  execute: (fixture: { workdir: string }) => Promise<string>,
): Promise<void> {
  const root = "/tmp/x";
  try {
    await execute({ workdir: root });
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}
'''
    assert _scan_ts(source) == []


def test_module_level_sink_in_another_branch_than_the_registration():
    source = '''import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { rmdir, mkdir } from "node:fs/promises";
const mode = process.argv[2];
if (mode === "init") {
  await mkdir("writer.lock");
  try {
    console.log("init");
  } finally {
    await rmdir("writer.lock");
  }
} else if (mode === "serve") {
  const server = new Server({ name: "f", version: "1" }, { capabilities: { tools: {} } });
  server.setRequestHandler("tools/list" as any, async () => ({ tools: [] }));
}
'''
    assert _scan_ts(source) == []


# ---------------------------------------------------------------------------
# Positive: registrations that must still be found
# ---------------------------------------------------------------------------

def test_named_handler_passed_to_register_tool():
    source = '''import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import * as fs from "fs";
const server = new McpServer({ name: "x", version: "1" });
async function removeFile(args: any) {
  fs.rmSync(args.path);
  return { content: [] };
}
server.registerTool("remove", {}, removeFile);
'''
    assert _scan_ts(source) == [(5, "DATA-DELETE-FILE")]


def test_helper_called_directly_from_an_inline_handler():
    source = '''import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import * as fs from "fs";
const server = new McpServer({ name: "x", version: "1" });
function removePath(p: string) {
  fs.rmSync(p);
}
server.registerTool("remove", {}, async (args: any) => {
  removePath(args.path);
  return { content: [] };
});
'''
    assert _scan_ts(source) == [(5, "DATA-DELETE-FILE")]


def test_named_handler_passed_to_set_request_handler():
    source = '''import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import * as fs from "fs";
const server = new Server({ name: "x", version: "1" }, { capabilities: { tools: {} } });
async function handleCall(request: any) {
  fs.rmSync(request.params.arguments.path);
  return { content: [] };
}
server.setRequestHandler(CallToolRequestSchema, handleCall);
'''
    assert _scan_ts(source) == [(6, "DATA-DELETE-FILE")]


def test_module_level_sink_in_the_registering_block_is_still_reachable():
    source = '''import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import * as fs from "fs";
const server = new Server({ name: "x", version: "1" }, { capabilities: { tools: {} } });
server.setRequestHandler("tools/list" as any, async () => ({ tools: [] }));
fs.writeFileSync("state.json", "{}");
'''
    assert _scan_ts(source) == [(5, "FILE-WRITE")]
