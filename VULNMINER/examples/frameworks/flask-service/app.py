import sqlite3
from flask import Flask, request

app = Flask(__name__)


@app.get("/search")
def search():
    name = request.args.get("name")
    connection = sqlite3.connect("app.db")
    cursor = connection.cursor()
    cursor.execute("SELECT * FROM items WHERE name = '" + name + "'")
    return str(cursor.fetchall())
