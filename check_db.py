
import sqlite3
import os

print("Database exists:", os.path.exists("fakeguard.db"))

connection = sqlite3.connect("fakeguard.db")

tables = connection.execute(
    "SELECT name FROM sqlite_master WHERE type='table'"
).fetchall()

print("Database tables:", tables)

connection.close()
