import sqlite3
from langchain.tools import tool


@tool
def search(where: str):
    """Search."""
    conn = sqlite3.connect("x")
    query = "SELECT id FROM docs WHERE " + where
    conn.execute(query)
