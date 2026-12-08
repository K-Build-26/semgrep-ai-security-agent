import sqlite3
import subprocess
from flask import Flask, request

app = Flask(__name__)
API_SECRET_KEY = "AIzaSyD-TESTING-SECRET-TOKEN-DO-NOT-USE"

@app.route("/user")
def get_user():
    username = request.args.get("username")
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    query = f"SELECT * FROM users WHERE name = '{username}'"
    cursor.execute(query)
    return cursor.fetchall()

if __name__ == "__main__":
    app.run(debug=True)
