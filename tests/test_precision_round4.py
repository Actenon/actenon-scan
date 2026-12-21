"""Precision round 4: receivers, SQL verbs, tool helpers and one-level helper flow.

Generic root causes of the false positives in the third corpus-study census.
Half of these tests are shapes that must stay reported, because each fix ends
a flow or drops a match.
"""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from actenon_scan.engine import scan_path

_HEAD = "from mcp.server.fastmcp import FastMCP\nmcp = FastMCP('x')\n"


def _scan(tmp_path: Path, src: str) -> list[tuple[str, str]]:
    f = tmp_path / "server.py"
    f.write_text(_HEAD + textwrap.dedent(src))
    return sorted((x.rule_id, x.severity) for x in scan_path(str(f)).findings if not x.suppressed)


# --- A: HTTP egress needs an HTTP client -------------------------------------

@pytest.mark.parametrize("src", [
    "from pymemcache.client.base import Client\n@mcp.tool()\ndef t(key: str):\n    client = Client('h')\n    client.delete(key)\n",
    "from cache import Manager\n@mcp.tool()\ndef t(key: str):\n    client = Manager.get_connection()\n    client.delete(key)\n",
    "from sqlalchemy.orm import Session\n@mcp.tool()\ndef t(obj: str, session: Session):\n    session.delete(obj)\n",
], ids=["memcached", "factory", "orm-session"])
def test_non_http_clients_are_not_egress(tmp_path, src):
    assert [r for r, _ in _scan(tmp_path, src)].count("NET-EGRESS") == 0


@pytest.mark.parametrize("src", [
    "import httpx\n@mcp.tool()\ndef t(x: str):\n    with httpx.Client() as client:\n        client.delete(x)\n",
    "from httpx import AsyncClient\n@mcp.tool()\nasync def t(x: str):\n    async with AsyncClient() as client:\n        await client.post(x)\n",
    "import aiohttp\n@mcp.tool()\nasync def t(x: str, session: aiohttp.ClientSession):\n    await session.put(x)\n",
    "import requests\ndef make() -> 'requests.Session':\n    return requests.Session()\n@mcp.tool()\ndef t(x: str):\n    session = make()\n    session.delete(x)\n",
    "import requests\ndef make():\n    s = requests.Session()\n    return s\n@mcp.tool()\ndef t(x: str):\n    client = make()\n    client.patch(x)\n",
    # client built in another module: the call itself is shaped like HTTP
    # (`import requests` gets the file past the engine's sink-word pre-filter)
    "import requests\nfrom shared import client\n@mcp.tool()\ndef t(x: str):\n    client.post('/v1/items', x)\n",
    "import requests\nfrom shared import client\n@mcp.tool()\ndef t(x: str):\n    client.post(x, json={'a': 1})\n",
    "from shared import client\n@mcp.tool()\ndef t(url: str):\n    client.delete(url)\n",
], ids=["with", "from-import", "annotation", "returns", "returned-local", "path", "json-kw", "url-name"])
def test_http_clients_are_still_egress(tmp_path, src):
    assert "NET-EGRESS" in [r for r, _ in _scan(tmp_path, src)]


# --- C: a statement is classified by its verb ---------------------------------

_SQL = """
import sqlite3
from textwrap import dedent
from psycopg2 import sql
@mcp.tool()
def t(x: str):
    cursor = sqlite3.connect('d').cursor()
    q = {q}
    cursor.execute(q)
"""


@pytest.mark.parametrize("q, rule", [
    ("f'SELECT * FROM {x}'", "SQL-READ-DYNAMIC"),
    ("f'  -- note\\n (SELECT {x})'", "SQL-READ-DYNAMIC"),
    ("sql.SQL('SELECT * FROM {t}').format(t=sql.Identifier(x))", "SQL-READ-DYNAMIC"),
    ("dedent(f'SELECT {x}')", "SQL-READ-DYNAMIC"),
    ("f'INSERT INTO t VALUES ({x})'", "DATABASE-MUTATE"),
    ("f'CREATE TABLE {x} (a int)'", "DATABASE-MUTATE"),
    ("f'DELETE FROM {x}'", "DATA-DELETE-SQL"),
    ("f'DROP TABLE {x}'", "DATA-DELETE-SQL"),
    # a read keyword in front does not hide a write
    ("f'WITH d AS (DELETE FROM a WHERE b={x} RETURNING *) SELECT * FROM d'", "DATA-DELETE-SQL"),
    ("f'SELECT {x}; DROP TABLE a'", "DATA-DELETE-SQL"),
    # the caller writes the whole statement, or its verb
    ("x", "DATA-DELETE-SQL"),
    ("f'{x} FROM t'", "DATA-DELETE-SQL"),
    ("build(x)", "DATA-DELETE-SQL"),
])
def test_sql_is_classified_by_verb(tmp_path, q, rule):
    assert [r for r, _ in _scan(tmp_path, _SQL.format(q=q))] == [rule]


# --- B: a method another entry method calls is a helper ------------------------

_TOOL = """
from tools import Tool
class Base(Tool):
    def _run(self, source, name):
        with open(name, 'w') as f:
            f.write(source)
class Sh(Base):
    def execute(self, command: str, path: str = ''):
        return self._run(command, {name})
"""


def test_helper_given_a_constant_target_is_reported_but_not_high(tmp_path):
    assert _scan(tmp_path, _TOOL.format(name="'/tmp/script.sh'")) == [("FILE-OPEN-WRITE", "medium")]


def test_helper_given_a_model_target_stays_high(tmp_path):
    assert _scan(tmp_path, _TOOL.format(name="path")) == [("FILE-OPEN-WRITE", "high")]


def test_sync_async_pair_are_both_entry_points(tmp_path):
    src = """
    import os
    from langchain.tools import BaseTool
    class Rm(BaseTool):
        def _run(self, path: str):
            os.remove(path)
        async def _arun(self, path: str):
            return self._run('/fixed')
    """
    assert _scan(tmp_path, src) == [("DATA-DELETE-OS", "high")]


# --- C: one-level helper flow, stopping only on proof ----------------------------

_FLOW = """
import mimetypes, os, requests
from mimetypes import guess_extension
EXT = {{'a': '.a'}}
{helper}
@mcp.tool()
def t(url: str):
    p = {expr}
    os.remove(p)
"""


@pytest.mark.parametrize("helper, expr", [
    ("", "f'/d/file{mimetypes.guess_extension(url)}'"),
    ("", "'/d/file' + (guess_extension(url) or '')"),
    ("def h(u):\n    return '/d/a' if u.startswith('x') else '/d/b'\n", "h(url)"),
    ("def h(u, base):\n    return base + '/fixed'\n", "h(url, '/d')"),
], ids=["guess-extension", "imported", "constant-returns", "unused-argument"])
def test_provably_fixed_values_are_not_high(tmp_path, helper, expr):
    assert ("DATA-DELETE-OS", "medium") in _scan(tmp_path, _FLOW.format(helper=helper, expr=expr))


@pytest.mark.parametrize("helper, expr", [
    # raw response data is never a fixed vocabulary
    ("", "'/d/' + requests.get(url).headers['x-name']"),
    ("", "'/d/' + requests.get(url).text"),
    ("def h(u):\n    return '/d/' + u\n", "h(url)"),
    ("def h(u):\n    parts = []\n    parts.append(u)\n    return '/'.join(parts)\n", "h(url)"),
    ("def h(u):\n    d = {}\n    d['p'] = u\n    return d['p']\n", "h(url)"),
    ("def h(u):\n    a = [u]\n    b = []\n    b.extend(a)\n    c = []\n    c += b\n    return c[0]\n", "h(url)"),
    ("def h(u):\n    def g():\n        return u\n    return g()\n", "h(url)"),
    ("def h(u):\n    yield u\n", "next(h(url))"),
    ("def h(*a, **k):\n    return k['u']\n", "h(u=url)"),
    ("def h(u):\n    if '..' in u:\n        raise ValueError()\n    return u\n", "h(url)"),
    ("def guess_extension(u):\n    return u\n", "guess_extension2(url)"),
    ("def h(u):\n    return '/fixed'\nh = str\n", "h(url)"),
], ids=["headers", "body", "concat", "append", "dict-store", "extend-chain", "closure", "generator",
        "kwargs", "validator", "unknown-function", "rebound-helper"])
def test_unproven_values_stay_high(tmp_path, helper, expr):
    assert ("DATA-DELETE-OS", "high") in _scan(tmp_path, _FLOW.format(helper=helper, expr=expr))
