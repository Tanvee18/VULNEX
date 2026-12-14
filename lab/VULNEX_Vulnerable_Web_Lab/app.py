from flask import Flask, request, render_template, redirect, url_for, session, jsonify, send_file
import sqlite3, os, io, csv, secrets
from pathlib import Path

BASE = Path(__file__).resolve().parent
DB_PATH = BASE / "lab.db"
app = Flask(__name__)
# Synthetic training app only; do not use a predictable Flask signing key.
# A process-local key invalidates lab sessions when the server restarts.
app.secret_key = os.environ.get("VULNEX_LAB_SECRET_KEY") or secrets.token_hex(32)

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with db() as con:
        con.executescript("""
        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS notes;
        DROP TABLE IF EXISTS products;
        CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT, email TEXT);
        CREATE TABLE notes(id INTEGER PRIMARY KEY, owner_id INTEGER, title TEXT, body TEXT);
        CREATE TABLE products(id INTEGER PRIMARY KEY, name TEXT, price REAL, description TEXT);
        INSERT INTO users VALUES
          (1,'alice','alice123','user','alice@example.test'),
          (2,'bob','bob123','user','bob@example.test'),
          (3,'admin','admin123','admin','admin@example.test');
        INSERT INTO notes VALUES
          (1,1,'Alice private note','Alice demo note: project launch checklist.'),
          (2,2,'Bob private note','Bob demo note: internal test record.'),
          (3,3,'Admin note','Demo-only admin note.');
        INSERT INTO products VALUES
          (1,'Demo laptop',799.00,'Synthetic product record'),
          (2,'USB security key',29.00,'Synthetic product record'),
          (3,'Test router',89.00,'Synthetic product record');
        """)

@app.route("/")
def home():
    return render_template("index.html")

@app.route("/login", methods=["GET","POST"])
def login():
    error = ""
    if request.method == "POST":
        username = request.form.get("username","")
        password = request.form.get("password","")
        # INTENTIONAL VULNERABILITY: SQL injection through string concatenation.
        query = f"SELECT id, username, role FROM users WHERE username='{username}' AND password='{password}'"
        try:
            row = db().execute(query).fetchone()
            if row:
                session["user_id"] = row["id"]
                session["username"] = row["username"]
                session["role"] = row["role"]
                return redirect(url_for("dashboard"))
            error = "Invalid credentials"
        except sqlite3.Error as exc:
            error = f"SQL error: {exc}"
    return render_template("login.html", error=error)

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))

@app.route("/dashboard")
def dashboard():
    if not session.get("user_id"):
        return redirect(url_for("login"))
    return render_template("dashboard.html")

@app.route("/api/users")
def users():
    # INTENTIONAL VULNERABILITY: exposes demo user records without authentication.
    rows = db().execute("SELECT id, username, role, email FROM users").fetchall()
    return jsonify([dict(r) for r in rows])

@app.route("/notes")
def notes():
    if not session.get("user_id"):
        return redirect(url_for("login"))
    # INTENTIONAL VULNERABILITY: no ownership check; user controls note id.
    note_id = request.args.get("id", "1")
    row = db().execute(f"SELECT * FROM notes WHERE id={note_id}").fetchone()
    if not row:
        return "Note not found", 404
    return render_template("note.html", note=row)

@app.route("/search")
def search():
    # INTENTIONAL VULNERABILITY: reflected XSS; query is rendered unescaped.
    term = request.args.get("q", "")
    return render_template("search.html", term=term)

@app.route("/guestbook", methods=["GET","POST"])
def guestbook():
    # INTENTIONAL VULNERABILITY: stored XSS using process-local storage.
    if "guestbook" not in app.config:
        app.config["guestbook"] = []
    if request.method == "POST":
        app.config["guestbook"].append(request.form.get("message",""))
        return redirect(url_for("guestbook"))
    return render_template("guestbook.html", messages=app.config["guestbook"])

@app.route("/download")
def download():
    # INTENTIONAL VULNERABILITY: path traversal within this lab's own files.
    name = request.args.get("file", "sample.txt")
    target = (BASE / "files" / name).resolve()
    try:
        return send_file(target, as_attachment=True)
    except Exception:
        return "File unavailable", 404

@app.route("/admin")
def admin():
    # INTENTIONAL VULNERABILITY: client-side role is not checked server-side.
    return render_template("admin.html")

@app.route("/api/preview")
def preview():
    # SAFE SIMULATION of SSRF: no outbound network requests are made.
    target = request.args.get("url","")
    if "127.0.0.1" in target or "localhost" in target:
        return jsonify({"simulated_response":"Internal demo service","flag":"VULNEX-LAB-ONLY","requested_target":target})
    return jsonify({"simulated_response":"External fetch is disabled in this lab","requested_target":target})

@app.route("/export")
def export():
    # INTENTIONAL VULNERABILITY: CSV formula injection in exported user-controlled values.
    value = request.args.get("value", "ordinary demo text")
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["record_id","user_supplied_value"])
    writer.writerow([1, value])
    return app.response_class(output.getvalue(), mimetype="text/csv",
                              headers={"Content-Disposition":"attachment; filename=lab-export.csv"})

@app.route("/health")
def health():
    return jsonify({"status":"ok","mode":"intentionally-vulnerable-local-lab"})

if __name__ == "__main__":
    init_db()
    # Native runs stay on loopback. Docker opts into an internal wildcard bind;
    # the compose file publishes that port only on host loopback.
    container_mode = os.environ.get("VULNEX_LAB_CONTAINER") == "1"
    host = "0.0.0.0" if container_mode else "127.0.0.1"
    port = int(os.environ.get("VULNEX_LAB_PORT", "5005"))
    app.run(host=host, port=port, debug=False)
