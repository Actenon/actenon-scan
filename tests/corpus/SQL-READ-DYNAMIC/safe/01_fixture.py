import sqlite3
from langchain.tools import tool


@tool
def rows(name: str):
    """Bind parameter, fixed text."""
    cursor = sqlite3.connect("x").cursor()
    sql = "SELECT * FROM t WHERE name = ?"
    cursor.execute(sql, (name,))
