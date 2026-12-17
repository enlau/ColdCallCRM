import csv
import argparse
import getpass
import io
import os
import secrets
import sqlite3
import tempfile
import time
import uuid
from datetime import datetime, timedelta
from decimal import Decimal, InvalidOperation
from pathlib import Path
from urllib.parse import urlsplit

from flask import Flask, abort, g, jsonify, render_template, request, send_file, send_from_directory, session, redirect, url_for
from werkzeug.exceptions import HTTPException
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash

BASE = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("CRM_DATA_DIR", str(BASE))).resolve()
DATA_DIR.mkdir(parents=True, exist_ok=True)
PRODUCTION = os.environ.get("CRM_PRODUCTION") == "1"
SESSION_KEY = os.environ.get("CRM_SECRET_KEY", "")
if PRODUCTION and len(SESSION_KEY) < 32:
    raise RuntimeError("Production requires a persistent CRM_SECRET_KEY of at least 32 characters.")
app = Flask(__name__)
app.config.update(DATABASE=DATA_DIR / "crm.db", UPLOAD_FOLDER=DATA_DIR / "uploads",
                  MAX_CONTENT_LENGTH=32 * 1024 * 1024,
                  TRUSTED_HOSTS=os.environ.get("CRM_TRUSTED_HOSTS", "localhost,127.0.0.1,[::1]").split(","))
# Hosting workers share a persistent secret; local restarts invalidate sessions.
app.config.update(SECRET_KEY=SESSION_KEY or secrets.token_hex(32), SESSION_COOKIE_NAME="crm_session",
                  SESSION_COOKIE_SECURE=PRODUCTION,
                  SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict",
                  PERMANENT_SESSION_LIFETIME=timedelta(hours=8), SESSION_REFRESH_EACH_REQUEST=False)
STATUSES = ["To Call", "No Answer / Voicemail", "Follow-Up Needed", "Pitch Sent",
            "Active Client", "Not Interested"]
PAYMENTS = ["Unpaid", "Deposit Paid", "Paid", "Overdue"]
TAGS = ["Cold Call", "Website Update", "Problem/Bug", "Billing"]
FIELDS = "business_name contact_name phone email city_niche google_maps_url current_website status project_price payment_status monthly_fee next_followup brand_colors social_links hosting_notes".split()
DEFAULT_SCRIPT = "Hi, is this the owner of [business]? I'm [name], a local web designer. I found you on Google Maps and had an idea for your website. Have you got 30 seconds?\n\nI help local businesses turn visitors into enquiries with a fast, clear website. How are most new customers finding you today?\n\nWould it be useful if I sent you a quick example? What's the best email?\n\nAgree on a specific time to follow up and log the call."
DEFAULT_OBJECTIONS = "We already have a website.\nAbsolutely. Are you happy with how many enquiries it brings in?\n\nIt's too expensive.\nWhat budget would make sense? We can start with the essentials.\n\nI'm busy.\nOf course. Is tomorrow morning or afternoon better for a quick call?\n\nSend me information.\nHappy to. What would you most like to improve, and when should I follow up?"


def db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"], timeout=15)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_error=None):
    connection = g.pop("db", None)
    if connection is not None:
        connection.close()


def init_db():
    Path(app.config["UPLOAD_FOLDER"]).mkdir(parents=True, exist_ok=True)
    db().executescript("""
        CREATE TABLE IF NOT EXISTS leads (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            business_name TEXT NOT NULL, contact_name TEXT NOT NULL DEFAULT '',
            phone TEXT NOT NULL DEFAULT '', email TEXT NOT NULL DEFAULT '',
            city_niche TEXT NOT NULL DEFAULT '', google_maps_url TEXT NOT NULL DEFAULT '',
            current_website TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'To Call',
            project_price REAL NOT NULL DEFAULT 0 CHECK(project_price >= 0),
            payment_status TEXT NOT NULL DEFAULT 'Unpaid',
            monthly_fee REAL NOT NULL DEFAULT 0 CHECK(monthly_fee >= 0),
            next_followup TEXT, brand_colors TEXT NOT NULL DEFAULT '',
            social_links TEXT NOT NULL DEFAULT '', hosting_notes TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL DEFAULT (datetime('now','localtime'))
        );
        CREATE TABLE IF NOT EXISTS notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            lead_id INTEGER NOT NULL REFERENCES leads(id) ON DELETE CASCADE,
            tag TEXT NOT NULL, content TEXT NOT NULL,
            is_resolved INTEGER NOT NULL DEFAULT 0 CHECK(is_resolved IN (0,1)),
            created_at TEXT NOT NULL DEFAULT (datetime('now','localtime'))
        );
        CREATE TABLE IF NOT EXISTS assets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            lead_id INTEGER NOT NULL REFERENCES leads(id) ON DELETE CASCADE,
            filename TEXT NOT NULL UNIQUE, original_name TEXT NOT NULL,
            caption TEXT NOT NULL DEFAULT '',
            uploaded_at TEXT NOT NULL DEFAULT (datetime('now','localtime'))
        );
        CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS auth (
            id INTEGER PRIMARY KEY CHECK(id=1), password_hash TEXT NOT NULL,
            version TEXT NOT NULL, failures INTEGER NOT NULL DEFAULT 0,
            locked_until REAL NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_leads_status ON leads(status);
        CREATE INDEX IF NOT EXISTS idx_leads_followup ON leads(next_followup);
        CREATE INDEX IF NOT EXISTS idx_notes_lead ON notes(lead_id, created_at);
        CREATE INDEX IF NOT EXISTS idx_notes_calls ON notes(tag, created_at);
        CREATE INDEX IF NOT EXISTS idx_assets_lead ON assets(lead_id);
    """)
    with db():
        db().executemany("INSERT OR IGNORE INTO settings(key,value) VALUES (?,?)",
                         [("script", DEFAULT_SCRIPT), ("objections", DEFAULT_OBJECTIONS)])


@app.before_request
def protect_writes():
    if request.routing_exception is not None:
        raise request.routing_exception
    if request.endpoint != "login":
        account = db().execute("SELECT version FROM auth WHERE id=1").fetchone()
        if not account or session.get("auth_version") != account["version"]:
            if request.path.startswith("/api/"):
                abort(401, "Please sign in to your CRM.")
            return redirect(url_for("login"))
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        supplied = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
        expected = session.get("csrf_token", "")
        if not expected or not secrets.compare_digest(supplied.encode(), expected.encode()):
            abort(403, "Reload the page before saving again.")


def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


@app.route("/login", methods=["GET", "POST"])
def login():
    error, status = "", 200
    account = db().execute("SELECT * FROM auth WHERE id=1").fetchone()
    if request.method == "POST" and account:
        password = request.form.get("password", "")
        # Serialize attempts so parallel requests cannot bypass the cooldown.
        with db():
            db().execute("BEGIN IMMEDIATE")
            account = db().execute("SELECT * FROM auth WHERE id=1").fetchone()
            if account["locked_until"] > time.time():
                error, status = "Too many attempts. Wait one minute and try again.", 429
            elif len(password) > 1024 or not check_password_hash(account["password_hash"], password):
                failures = account["failures"] + 1
                locked = time.time() + 60 if failures >= 5 else 0
                db().execute("UPDATE auth SET failures=?,locked_until=? WHERE id=1",
                             (0 if locked else failures, locked))
                error, status = "Incorrect password.", 401
            else:
                db().execute("UPDATE auth SET failures=0,locked_until=0 WHERE id=1")
                session.clear()
                session.permanent = True
                session["auth_version"] = account["version"]
                csrf_token()
                return redirect(url_for("index"))
    return render_template("index.html", login_view=True, configured=bool(account),
                           error=error, token=csrf_token()), status


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


def set_password():
    print("Set your CRM password (12–1024 characters). Input is hidden.")
    while True:
        password = getpass.getpass("New password: ")
        if not 12 <= len(password) <= 1024:
            print("Please use between 12 and 1024 characters.")
            continue
        if password != getpass.getpass("Confirm password: "):
            print("Passwords did not match. Try again.")
            continue
        with db():
            db().execute("""INSERT INTO auth(id,password_hash,version) VALUES (1,?,?)
                ON CONFLICT(id) DO UPDATE SET password_hash=excluded.password_hash,
                version=excluded.version,failures=0,locked_until=0""",
                         (generate_password_hash(password), secrets.token_hex(32)))
        print("Password saved. Existing logins have been invalidated.")
        return


@app.after_request
def response_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.errorhandler(HTTPException)
def http_error(error):
    return jsonify(error=error.description), error.code


@app.errorhandler(sqlite3.Error)
def database_error(error):
    app.logger.exception("Database operation failed")
    return jsonify(error="Database unavailable or busy. Please try again."), 500


@app.errorhandler(OSError)
def disk_error(error):
    app.logger.exception("Disk operation failed")
    return jsonify(error="Could not read or write local files. Check disk space and permissions."), 500


def body():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        abort(400, "Expected a JSON object.")
    return data


def text_value(value, field, limit=10000):
    if value is None:
        return ""
    if not isinstance(value, str) or len(value) > limit or "\x00" in value:
        abort(400, f"Invalid {field}; maximum {limit} characters.")
    return value.strip()


def validate_lead(data):
    result = {}
    for field in FIELDS:
        value = data.get(field, "")
        if field in {"project_price", "monthly_fee"}:
            try:
                amount = Decimal(str(value or 0))
                if not amount.is_finite() or amount < 0 or amount > 999999999:
                    raise InvalidOperation
                result[field] = float(amount.quantize(Decimal("0.01")))
            except (InvalidOperation, ValueError):
                abort(400, f"{field} must be a nonnegative amount below 1 billion.")
        else:
            result[field] = text_value(value, field)
    if not result["business_name"]:
        abort(400, "Business name is required.")
    result["status"] = result["status"] or "To Call"
    result["payment_status"] = result["payment_status"] or "Unpaid"
    if result["status"] not in STATUSES or result["payment_status"] not in PAYMENTS:
        abort(400, "Choose a valid status and payment status.")
    for field in ("google_maps_url", "current_website"):
        value = result[field]
        if value:
            try:
                parsed = urlsplit(value)
                valid = parsed.scheme in {"http", "https"} and bool(parsed.hostname)
            except ValueError:
                valid = False
            if not valid:
                abort(400, f"{field} must start with http:// or https://.")
    if result["next_followup"]:
        try:
            when = datetime.fromisoformat(result["next_followup"])
            if when.tzinfo is not None:
                raise ValueError
            result["next_followup"] = when.isoformat(timespec="minutes")
        except ValueError:
            abort(400, "Use a local follow-up date/time, e.g. 2026-11-12T09:30.")
    else:
        result["next_followup"] = None
    return result


def get_lead(lead_id):
    lead = db().execute("SELECT * FROM leads WHERE id=?", (lead_id,)).fetchone()
    if lead is None:
        abort(404, "Lead not found.")
    return dict(lead)


def insert_lead(data):
    return db().execute(f"INSERT INTO leads ({','.join(FIELDS)}) VALUES ({','.join('?' for _ in FIELDS)})",
                        [data[field] for field in FIELDS]).lastrowid


@app.get("/")
def index():
    return render_template("index.html", token=csrf_token(), statuses=STATUSES,
                           payments=PAYMENTS, tags=TAGS)


@app.get("/api/stats")
def stats():
    row = db().execute("""SELECT COUNT(*) AS total,
        COALESCE(SUM(next_followup IS NOT NULL AND datetime(next_followup) <= datetime('now','localtime')),0) AS due,
        COALESCE(SUM(status='Active Client' AND payment_status='Paid' AND (project_price>0 OR monthly_fee>0)),0) AS active
        FROM leads""").fetchone()
    calls = db().execute("SELECT COUNT(*) FROM notes WHERE tag='Cold Call' AND date(created_at)=date('now','localtime')").fetchone()[0]
    return jsonify(**dict(row), calls=calls)


@app.get("/api/leads")
def list_leads():
    query = request.args.get("q", "").strip()
    status = request.args.get("status", "")
    sql, parameters = "SELECT * FROM leads WHERE 1=1", []
    if query:
        sql += " AND (" + " OR ".join(f"instr(lower({field}),lower(?))>0" for field in
                                     ["business_name", "contact_name", "phone", "email", "city_niche"]) + ")"
        parameters.extend([query] * 5)
    if status:
        if status not in STATUSES:
            abort(400, "Invalid status filter.")
        sql += " AND status=?"
        parameters.append(status)
    sql += " ORDER BY created_at DESC, id DESC"
    return jsonify([dict(row) for row in db().execute(sql, parameters)])


@app.post("/api/leads")
def create_lead():
    data = validate_lead(body())
    with db():
        lead_id = insert_lead(data)
    return jsonify(get_lead(lead_id)), 201


@app.get("/api/leads/<int:lead_id>")
def lead_detail(lead_id):
    lead = get_lead(lead_id)
    lead["notes"] = [dict(row) for row in db().execute(
        "SELECT * FROM notes WHERE lead_id=? ORDER BY created_at ASC,id ASC", (lead_id,))]
    lead["assets"] = [dict(row) for row in db().execute(
        "SELECT * FROM assets WHERE lead_id=? ORDER BY uploaded_at DESC,id DESC", (lead_id,))]
    return jsonify(lead)


@app.put("/api/leads/<int:lead_id>")
def update_lead(lead_id):
    get_lead(lead_id)
    data = validate_lead(body())
    with db():
        db().execute(f"UPDATE leads SET {','.join(field+'=?' for field in FIELDS)} WHERE id=?",
                     [data[field] for field in FIELDS] + [lead_id])
    return jsonify(get_lead(lead_id))


@app.post("/api/leads/<int:lead_id>/notes")
def add_note(lead_id):
    get_lead(lead_id)
    data = body()
    tag = data.get("tag")
    content = text_value(data.get("content"), "note", 20000)
    if tag not in TAGS or not content:
        abort(400, "Choose a tag and enter a note.")
    with db():
        db().execute("INSERT INTO notes(lead_id,tag,content) VALUES (?,?,?)", (lead_id, tag, content))
    return jsonify(ok=True), 201


@app.patch("/api/notes/<int:note_id>")
def resolve_note(note_id):
    note = db().execute("SELECT * FROM notes WHERE id=?", (note_id,)).fetchone()
    if note is None:
        abort(404, "Note not found.")
    value = body().get("is_resolved")
    if note["tag"] not in {"Website Update", "Problem/Bug"} or type(value) is not bool:
        abort(400, "Only website updates and bugs can be resolved; use true or false.")
    with db():
        db().execute("UPDATE notes SET is_resolved=? WHERE id=?", (int(value), note_id))
    return jsonify(ok=True)


@app.post("/api/import")
def import_csv():
    upload = request.files.get("file")
    if upload is None or not upload.filename.lower().endswith(".csv"):
        abort(400, "Choose a UTF-8 CSV file.")
    raw = upload.read(5 * 1024 * 1024 + 1)
    if len(raw) > 5 * 1024 * 1024:
        abort(400, "CSV files must be 5 MB or smaller.")
    aliases = {"name": "business_name", "business": "business_name", "title": "business_name",
               "phone_number": "phone", "telephone": "phone", "website": "current_website",
               "maps_url": "google_maps_url", "google_maps_link": "google_maps_url",
               "city/niche": "city_niche", "city": "city_niche", "category": "city_niche"}
    try:
        reader = csv.DictReader(io.StringIO(raw.decode("utf-8-sig")), strict=True)
        if not reader.fieldnames:
            abort(400, "The CSV is empty.")
        headers = [header.strip().lower().replace(" ", "_") for header in reader.fieldnames]
        headers = [aliases.get(header, header) for header in headers]
        if "business_name" not in headers or len(set(headers)) != len(headers):
            abort(400, "CSV needs a business_name column and no duplicate mapped headers.")
        reader.fieldnames = headers
        records = []
        for row in reader:
            if len(records) >= 10000:
                abort(400, "Import at most 10,000 leads at a time.")
            if None in row:
                abort(400, f"CSV line {reader.line_num}: too many columns.")
            if not any(value and value.strip() for value in row.values()):
                continue
            try:
                records.append(validate_lead(row))
            except HTTPException as error:
                abort(400, f"CSV line {reader.line_num}: {error.description} Nothing imported.")
    except (UnicodeDecodeError, csv.Error):
        abort(400, "Invalid CSV. Export a comma-separated UTF-8 file and try again.")
    if not records:
        abort(400, "The CSV contains no leads.")
    with db():
        for record in records:
            insert_lead(record)
    return jsonify(imported=len(records))


@app.post("/api/leads/<int:lead_id>/assets")
def upload_assets(lead_id):
    get_lead(lead_id)
    files = request.files.getlist("files")
    if not 1 <= len(files) <= 20:
        abort(400, "Choose between 1 and 20 files.")
    prepared = []
    for file in files:
        name = secure_filename(file.filename or "")
        ext = Path(name).suffix.lower()
        content = file.read(12 * 1024 * 1024 + 1)
        valid = {".png": content.startswith(b"\x89PNG\r\n\x1a\n"),
                 ".jpg": content.startswith(b"\xff\xd8\xff"),
                 ".jpeg": content.startswith(b"\xff\xd8\xff"),
                 ".gif": content[:6] in (b"GIF87a", b"GIF89a"),
                 ".webp": content[:4] == b"RIFF" and content[8:12] == b"WEBP",
                 ".pdf": content.startswith(b"%PDF-")}
        if not name or not valid.get(ext) or len(content) > 12 * 1024 * 1024:
            abort(400, "Use PNG, JPG, GIF, WebP or PDF files, maximum 12 MB each (32 MB total).")
        prepared.append((uuid.uuid4().hex + ext, name, content))
    paths = []
    try:
        with db():
            for filename, original, content in prepared:
                path = Path(app.config["UPLOAD_FOLDER"]) / filename
                paths.append(path)
                path.write_bytes(content)
                db().execute("INSERT INTO assets(lead_id,filename,original_name) VALUES (?,?,?)",
                             (lead_id, filename, original))
    except Exception:
        for path in paths:
            path.unlink(missing_ok=True)
        raise
    return jsonify(uploaded=len(prepared)), 201


@app.patch("/api/assets/<int:asset_id>")
def caption_asset(asset_id):
    caption = text_value(body().get("caption"), "caption", 1000)
    with db():
        result = db().execute("UPDATE assets SET caption=? WHERE id=?", (caption, asset_id))
        if not result.rowcount:
            abort(404, "Asset not found.")
    return jsonify(ok=True)


@app.get("/uploads/<filename>")
def serve_asset(filename):
    asset = db().execute("SELECT * FROM assets WHERE filename=?", (filename,)).fetchone()
    if asset is None:
        abort(404, "Asset not found.")
    return send_from_directory(app.config["UPLOAD_FOLDER"], filename,
                               as_attachment=request.args.get("download") == "1" or filename.endswith(".pdf"),
                               download_name=asset["original_name"])


@app.route("/api/script", methods=["GET", "PUT"])
def script_settings():
    if request.method == "PUT":
        data = body()
        values = [(text_value(data.get(key), key, 30000), key) for key in ("script", "objections")]
        with db():
            db().executemany("UPDATE settings SET value=? WHERE key=?", values)
    return jsonify(dict(db().execute("SELECT key,value FROM settings").fetchall()))


@app.get("/api/backup")
def backup():
    # SQLite's backup API creates a consistent snapshot, even while the app is running.
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "crm.db"
        destination = sqlite3.connect(path)
        try:
            db().backup(destination)
        finally:
            destination.close()
        snapshot = path.read_bytes()
    # Bytes responses also work with Passenger/LiteSpeed file wrappers, which
    # require a real fileno() when Flask send_file is used.
    response = app.response_class(snapshot, mimetype="application/octet-stream")
    response.headers["Content-Disposition"] = 'attachment; filename="crm.db"'
    return response


with app.app_context():
    init_db()

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Local, password-protected CRM")
    parser.add_argument("--set-password", action="store_true", help="Set or reset the password, then exit")
    args = parser.parse_args()
    with app.app_context():
        if args.set_password or not db().execute("SELECT id FROM auth WHERE id=1").fetchone():
            try:
                set_password()
            except (EOFError, KeyboardInterrupt):
                raise SystemExit("\nPassword setup cancelled. CRM was not started.")
    if args.set_password:
        raise SystemExit(0)
    print(f"Database: {app.config['DATABASE']}\nUploads: {app.config['UPLOAD_FOLDER']}")
    app.run(host="127.0.0.1", port=5000, debug=False)
