import sqlite3
from langchain.tools import tool


@tool
def rows():
    """Interpolates a constant."""
    table = "docs"
    cursor = sqlite3.connect("x").cursor()
    sql = f"SELECT * FROM {table}"
    cursor.execute(sql)
