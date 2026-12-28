"""Demo app for AccessGuard. Run it only on your own computer.

python demo_app.py          -> has the access control flaw
python demo_app.py --fixed  -> flaw is fixed
"""
import sqlite3
import sys

from flask import Flask, abort, jsonify, redirect, request, session

app = Flask(__name__)
app.secret_key = "demo-only-secret"

FIXED = "--fixed" in sys.argv

# In-memory database: it starts fresh every time the app runs
db = sqlite3.connect(":memory:", check_same_thread=False)
db.executescript("""
CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT);
CREATE TABLE notes (id INTEGER PRIMARY KEY, owner_id INTEGER, text TEXT);
INSERT INTO users VALUES (1, 'alice', 'alice123'), (2, 'bob', 'bob123');
INSERT INTO notes VALUES (1, 1, 'Alice private note'), (2, 2, 'Bob private note');
""")


@app.route("/")
def home():
    if "user_id" not in session:
        return redirect("/login")
    rows = db.execute("SELECT id FROM notes WHERE owner_id = ?", (session["user_id"],))
    links = "".join(f'<li><a href="/notes/{r[0]}">Note {r[0]}</a></li>' for r in rows)
    return f"<h2>Your notes</h2><ul>{links}</ul>"


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = db.execute(
            "SELECT id FROM users WHERE username = ? AND password = ?",
            (request.form.get("username"), request.form.get("password")),
        ).fetchone()
        if user is None:
            return "Wrong username or password", 401
        session["user_id"] = user[0]
        return redirect("/")
    return (
        '<form method="post">'
        '<input name="username" placeholder="username"> '
        '<input name="password" type="password" placeholder="password"> '
        "<button>Log in</button></form>"
    )


@app.route("/notes/<int:note_id>")
def view_note(note_id):
    if "user_id" not in session:
        abort(401)
    note = db.execute("SELECT owner_id, text FROM notes WHERE id = ?", (note_id,)).fetchone()
    if note is None:
        abort(404)
    # The ownership check. Without it, anyone logged in can read any note.
    if FIXED and note[0] != session["user_id"]:
        abort(403)
    return jsonify(id=note_id, owner_id=note[0], text=note[1])


if __name__ == "__main__":
    print("Mode:", "FIXED" if FIXED else "VULNERABLE")
    app.run(host="127.0.0.1", port=5000)
