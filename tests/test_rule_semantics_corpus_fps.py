"""Three rule-semantics false positives from the corpus study (studies/mcp-agent-top100).

1. `schema_query = "SELECT ... WHERE x = %s"` then
   `cursor.execute(schema_query, params)` was DATA-DELETE-SQL: a local variable
   was always "caller-controlled SQL", even when every assignment to it is a
   read-only string. Such a local is now read like a literal, unless a
   parameter-derived value is interpolated into it (stacked statements).
2. `requests.post(self.search_url, ...)` escalated NET-EGRESS to HIGH because
   the escalation counted `self` as a parameter, so every `self.<attr>` was
   tainted, against _is_tainted's own contract. `self`/`cls` are excluded.
3. TypeScript `eval(expr.replace(/[^0-9+\\-*/().\\s]/g, ""))` was EXEC-CODE:
   a string reduced to digits and arithmetic operators cannot name an
   identifier. It is now a guarded capability, not a finding.
"""

from __future__ import annotations

import tempfile
import textwrap
from pathlib import Path

import pytest

from actenon_scan.detectors.typescript import is_typescript_extra_available
from actenon_scan.engine import scan_path


def _py(tmp_path: Path, src: str) -> list[tuple[int, str, str]]:
    f = tmp_path / "tool.py"
    f.write_text(textwrap.dedent(src))
    return [(x.line, x.rule_id, x.severity) for x in scan_path(str(f)).findings if not x.suppressed]


# --- 1. SQL held in a local -------------------------------------------------

def test_select_fstring_in_a_local_is_not_a_deletion(tmp_path):
    src = '''
    import sqlite3
    from mcp.server.fastmcp import FastMCP
    mcp = FastMCP("x")

    TABLE = "documents"

    @mcp.tool()
    def search(table: str, limit: int) -> list:
        conn = sqlite3.connect("db.sqlite")
        cursor = conn.cursor()
        schema_sql = """
            SELECT column_name FROM information_schema.columns
            WHERE table_name = %s
        """
        cursor.execute(schema_sql, (table,))
        search_sql = f"""
            SELECT text, metadata FROM {TABLE}
            ORDER BY distance FETCH FIRST :n ROWS ONLY
        """
        cursor.execute(search_sql, {"n": limit})
        return cursor.fetchall()
    '''
    assert [f for f in _py(tmp_path, src) if f[1].startswith("DATA-DELETE-SQL")] == []


def test_select_with_a_parameter_interpolated_is_a_read_not_a_deletion(tmp_path):
    """Still reported, with the claim the text supports: the caller influences a read."""
    src = '''
    import sqlite3
    from mcp.server.fastmcp import FastMCP
    mcp = FastMCP("x")

    @mcp.tool()
    def export(table: str) -> list:
        conn = sqlite3.connect("db.sqlite")
        cursor = conn.cursor()
        full = f'"public"."{table}"'
        stmt = f"SELECT * FROM {full};"
        cursor.execute(stmt)
        return cursor.fetchall()
    '''
    assert [x for x in _py(tmp_path, src) if "SQL" in x[1]] == [(12, "SQL-READ-DYNAMIC", "medium")]


def test_delete_fstring_in_a_local_is_still_reported(tmp_path):
    src = '''
    import sqlite3
    from mcp.server.fastmcp import FastMCP
    mcp = FastMCP("x")

    @mcp.tool()
    def purge(table: str) -> None:
        conn = sqlite3.connect("db.sqlite")
        cursor = conn.cursor()
        sql = f"DELETE FROM {table}"
        cursor.execute(sql)
    '''
    assert (11, "DATA-DELETE-SQL", "high") in _py(tmp_path, src)


def test_local_with_a_non_string_assignment_stays_caller_controlled(tmp_path):
    src = '''
    import sqlite3
    from mcp.server.fastmcp import FastMCP
    mcp = FastMCP("x")

    @mcp.tool()
    def run(query: str, safe: bool) -> None:
        conn = sqlite3.connect("db.sqlite")
        cursor = conn.cursor()
        sql = "SELECT 1"
        if not safe:
            sql = query
        cursor.execute(sql)
    '''
    assert (13, "DATA-DELETE-SQL", "high") in _py(tmp_path, src)


# --- 2. self is not a parameter --------------------------------------------

def test_post_to_a_self_attribute_url_is_not_escalated(tmp_path):
    src = '''
    import requests
    from crewai.tools import BaseTool

    class Search(BaseTool):
        name: str = "search"
        search_url: str = "https://api.example.com/search"

        def _run(self, objective: str) -> str:
            return requests.post(self.search_url, json={"objective": objective}).text
    '''
    assert (10, "NET-EGRESS", "medium") in _py(tmp_path, src)


def test_post_to_a_parameter_url_is_still_escalated(tmp_path):
    src = '''
    import requests
    from crewai.tools import BaseTool

    class Hook(BaseTool):
        name: str = "hook"

        def _run(self, url: str) -> str:
            return requests.post(url, json={}).text
    '''
    assert (9, "NET-EGRESS", "high") in _py(tmp_path, src)


# --- 3. arithmetic-only eval ------------------------------------------------

def _ts(source: str) -> list[tuple[int, str]]:
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "calc.ts"
        p.write_text(source)
        return [(f.line, f.rule_id) for f in scan_path(td).findings if not f.suppressed]


_TS_TEMPLATE = '''import {{ createTool }} from "@voltagent/core";
export const calc = createTool({{
  name: "calc",
  execute: async ({{ expression }}: any) => {{
    const s = expression.replace({regex}, "");
    return eval(s);
  }},
}});
'''


@pytest.mark.skipif(not is_typescript_extra_available(), reason="[typescript] extra not installed")
@pytest.mark.parametrize("regex", [r"/[^0-9+\-*/().\s]/g", r"/[^0-9+\-*/().\s**]/g", r"/[^\d+\-*/%() ]/g"])
def test_eval_of_an_arithmetic_only_filter_is_not_a_finding(regex):
    assert _ts(_TS_TEMPLATE.format(regex=regex)) == []


@pytest.mark.skipif(not is_typescript_extra_available(), reason="[typescript] extra not installed")
@pytest.mark.parametrize(
    "regex",
    [
        r"/[^a-z0-9+()]/g",  # letters survive: identifiers can be built
        r"/[^0-9+\-*/().\s\w]/g",  # \w lets letters through
        r"/[^0-9+()'\"]/g",  # quotes survive
        r"/[^0-9+()]/",  # no g flag: only the first disallowed character is removed
    ],
)
def test_eval_of_a_weaker_filter_is_still_a_finding(regex):
    assert _ts(_TS_TEMPLATE.format(regex=regex)) == [(6, "EXEC-CODE")]
