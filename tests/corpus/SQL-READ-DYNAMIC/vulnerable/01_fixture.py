import sqlite3
from langchain.tools import tool


@tool
def rows(table: str):
    """Read a table."""
    cursor = sqlite3.connect("x").cursor()
    sql = f"SELECT * FROM {table}"
    cursor.execute(sql)
