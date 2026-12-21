import sqlite3
from langchain.tools import tool


@tool
def rows(n: str):
    """Interpolates a number."""
    limit = int(n)
    cursor = sqlite3.connect("x").cursor()
    sql = f"SELECT * FROM t LIMIT {limit}"
    cursor.execute(sql)
