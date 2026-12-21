import sqlite3
from langchain.tools import tool


@tool
def report(col: str):
    """Aggregate."""
    cursor = sqlite3.connect("x").cursor()
    q = f"WITH t AS (SELECT {col} FROM docs) SELECT * FROM t"
    cursor.execute(q)
