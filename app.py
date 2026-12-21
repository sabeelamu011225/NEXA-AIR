import hmac
import os
import secrets
import sqlite3
import time
from datetime import date, datetime
from flask import Flask, render_template, request, redirect, session
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "temporary-local-key")

ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")

OTP_VALID_SECONDS = 300
OTP_MAX_TRIES = 5

DEFAULT_MODES = [
    "Cash",
    "UPI",
    "Credit Card",
    "Debit Card",
    "Net Banking",
    "Wallet App",
]

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "complaints.db")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def setup_db():
    conn = get_db()
    conn.execute(
        "CREATE TABLE IF NOT EXISTS complaints ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "name TEXT, phone TEXT, "
        "house_no TEXT, area TEXT, city TEXT, pincode TEXT, landmark TEXT, "
        "ac_type TEXT, problem_type TEXT, problem TEXT, "
        "status TEXT DEFAULT 'New', "
        "technician_id INTEGER)"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS technicians ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "name TEXT, phone TEXT UNIQUE, password_hash TEXT, "
        "pincodes TEXT, "
        "approved INTEGER DEFAULT 0, "
        "valid_until TEXT)"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS payments ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "kind TEXT, "
        "complaint_id INTEGER, "
        "technician_id INTEGER, "
        "amount REAL, "
        "mode TEXT, "
        "note TEXT, "
        "paid_on TEXT)"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS payment_modes ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "name TEXT UNIQUE)"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS settings ("
        "key TEXT PRIMARY KEY, "
        "value TEXT)"
    )
    count = conn.execute("SELECT COUNT(*) AS n FROM payment_modes").fetchone()["n"]
    if count == 0:
        for m in DEFAULT_MODES:
            conn.execute("INSERT INTO payment_modes (name) VALUES (?)", (m,))
    conn.commit()
    conn.close()


def get_modes():
    conn = get_db()
    rows = conn.execute("SELECT name FROM payment_modes ORDER BY id").fetchall()
    conn.close()
    return [r["name"] for r in rows]


def get_setting(key, default=""):
    conn = get_db()
    row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    conn.close()
    return row["value"] if row else default


def is_valid_date(text):
    try:
        datetime.strptime(text, "%Y-%m-%d")
        return True
    except (ValueError, TypeError):
        return False


def safe_equal(a, b):
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def send_otp(phone, otp):
    # Abhi code sirf server ke log me dikhta hai.
    # SMS service lene ke baad yahin SMS bhejne ka code lagega.
    print("OTP for " + phone + " is " + otp)


@app.route("/")
def landing():
    return render_template("main/home.html")


@app.route("/complaint", methods=["GET", "POST"])
def home():
    message = ""
    error = ""
    if request.method == "POST":
        form = request.form
        name = form.get("name", "").strip()
        phone = form.get("phone", "").strip()
        house_no = form.get("house_no", "").strip()
        area = form.get("area", "").strip()
        city = form.get("city", "").strip()
        pincode = form.get("pincode", "").strip()
        landmark = form.get("landmark", "").strip()
        ac_type = form.get("ac_type", "")
        problem_type = form.get("problem_type", "")
        problem = form.get("problem", "").strip()

        if not (phone.isdigit() and len(phone) == 10 and phone[0] in "6789"):
            error = "Please enter your complete 10 digit mobile number. Short or incomplete numbers are not accepted."
        elif not (pincode.isdigit() and len(pincode) == 6):
            error = "Please enter a valid 6 digit pincode."
        elif not (name and house_no and area and city):
            error = "Please fill in your name, house number, area and city so the technician can reach you."
        else:
            conn = get_db()
            conn.execute(
                "INSERT INTO complaints (name, phone, house_no, area, city, "
                "pincode, landmark, ac_type, problem_type, problem) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (name, phone, house_no, area, city, pincode, landmark,
                 ac_type, problem_type, problem),
            )
            conn.commit()
            conn.close()
            message = "Thank you " + name + ", your complaint has been registered. Our technician will contact you soon."
    return render_template("main/complaint.html", message=message, error=error)


# ---------------- Admin ----------------

@app.route("/login", methods=["GET", "POST"])
def login():
    error = ""
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        user_ok = safe_equal(username, ADMIN_USER)
        pass_ok = safe_equal(password, ADMIN_PASSWORD)
        if ADMIN_PASSWORD and user_ok and pass_ok:
            session.clear()
            session["admin"] = True
            return redirect("/admin")
        error = "Wrong username or password"
    return render_template("admin/login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")


@app.route("/admin")
def admin():
    if not session.get("admin"):
        return redirect("/login")
    conn = get_db()
    rows = conn.execute(
        "SELECT c.*, t.name AS tech_name FROM complaints c "
        "LEFT JOIN technicians t ON c.technician_id = t.id "
        "ORDER BY c.id DESC"
    ).fetchall()
    conn.close()
    return render_template("admin/admin.html", complaints=rows)


@app.route("/update/<int:complaint_id>/<new_status>")
def update_status(complaint_id, new_status):
    if not session.get("admin"):
        return redirect("/login")
    if new_status in ["New", "In Progress", "Done"]:
        conn = get_db()
        conn.execute(
            "UPDATE complaints SET status = ? WHERE id = ?",
            (new_status, complaint_id),
        )
        conn.commit()
        conn.close()
    return redirect("/admin")


@app.route("/admin/technicians")
def admin_technicians():
    if not session.get("admin"):
        return redirect("/login")
    conn = get_db()
    rows = conn.execute("SELECT * FROM technicians ORDER BY id DESC").fetchall()
    conn.close()
    return render_template("admin/admin_technicians.html", technicians=rows)


@app.route("/admin/approve/<int:tech_id>", methods=["POST"])
def approve_technician(tech_id):
    if not session.get("admin"):
        return redirect("/login")
    valid_until = request.form.get("valid_until", "")
    if not is_valid_date(valid_until):
        return redirect("/admin/technicians")
    conn = get_db()
    conn.execute(
        "UPDATE technicians SET approved = 1, valid_until = ? WHERE id = ?",
        (valid_until, tech_id),
    )
    conn.commit()
    conn.close()
    return redirect("/admin/technicians")


@app.route("/admin/block/<int:tech_id>")
def block_technician(tech_id):
    if not session.get("admin"):
        return redirect("/login")
    conn = get_db()
    conn.execute("UPDATE technicians SET approved = 0 WHERE id = ?", (tech_id,))
    conn.commit()
    conn.close()
    return redirect("/admin/technicians")


@app.route("/admin/reset/<int:tech_id>", methods=["POST"])
def reset_technician_password(tech_id):
    if not session.get("admin"):
        return redirect("/login")
    new_password = request.form.get("new_password", "")
    if len(new_password) >= 6:
        conn = get_db()
        conn.execute(
            "UPDATE technicians SET password_hash = ? WHERE id = ?",
            (generate_password_hash(new_password), tech_id),
        )
        conn.commit()
        conn.close()
    return redirect("/admin/technicians")


# ---------------- Admin settings ----------------

@app.route("/admin/settings")
def admin_settings():
    if not session.get("admin"):
        return redirect("/login")
    conn = get_db()
    modes = conn.execute("SELECT * FROM payment_modes ORDER BY id").fetchall()
    conn.close()
    return render_template(
        "admin/settings.html",
        modes=modes,
        subscription_amount=get_setting("subscription_amount", ""),
        error=request.args.get("error", ""),
        saved=request.args.get("saved", ""),
    )


@app.route("/admin/settings/mode/add", methods=["POST"])
def add_mode():
    if not session.get("admin"):
        return redirect("/login")
    name = request.form.get("name", "").strip()
    if not name:
        return redirect("/admin/settings?error=Please type a name")
    conn = get_db()
    exists = conn.execute(
        "SELECT id FROM payment_modes WHERE lower(name) = lower(?)", (name,)
    ).fetchone()
    if exists:
        conn.close()
        return redirect("/admin/settings?error=This payment method already exists")
    conn.execute("INSERT INTO payment_modes (name) VALUES (?)", (name,))
    conn.commit()
    conn.close()
    return redirect("/admin/settings?saved=Payment method added")


@app.route("/admin/settings/mode/delete/<int:mode_id>")
def delete_mode(mode_id):
    if not session.get("admin"):
        return redirect("/login")
    conn = get_db()
    conn.execute("DELETE FROM payment_modes WHERE id = ?", (mode_id,))
    conn.commit()
    conn.close()
    return redirect("/admin/settings?saved=Payment method removed")


@app.route("/admin/settings/subscription", methods=["POST"])
def save_subscription_amount():
    if not session.get("admin"):
        return redirect("/login")
    try:
        amount = float(request.form.get("subscription_amount", ""))
    except ValueError:
        return redirect("/admin/settings?error=Please enter a valid amount")
    if amount < 0:
        return redirect("/admin/settings?error=Amount cannot be negative")
    conn = get_db()
    conn.execute(
        "INSERT INTO settings (key, value) VALUES ('subscription_amount', ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (str(amount),),
    )
    conn.commit()
    conn.close()
    return redirect("/admin/settings?saved=Subscription amount saved")


# ---------------- Admin accounts ----------------

@app.route("/admin/accounts")
def admin_accounts():
    if not session.get("admin"):
        return redirect("/login")
    conn = get_db()

    total = conn.execute(
        "SELECT COALESCE(SUM(amount), 0) AS s FROM payments"
    ).fetchone()["s"]
    month_start = date.today().strftime("%Y-%m") + "-01"
    this_month = conn.execute(
        "SELECT COALESCE(SUM(amount), 0) AS s FROM payments WHERE paid_on >= ?",
        (month_start,),
    ).fetchone()["s"]
    service_total = conn.execute(
        "SELECT COALESCE(SUM(amount), 0) AS s FROM payments WHERE kind = 'Service'"
    ).fetchone()["s"]
    subscription_total = conn.execute(
        "SELECT COALESCE(SUM(amount), 0) AS s FROM payments WHERE kind = 'Subscription'"
    ).fetchone()["s"]

    by_mode = conn.execute(
        "SELECT mode, SUM(amount) AS s FROM payments GROUP BY mode ORDER BY s DESC"
    ).fetchall()

    by_tech = conn.execute(
        "SELECT t.name AS name, COUNT(p.id) AS n, SUM(p.amount) AS s "
        "FROM payments p JOIN technicians t ON p.technician_id = t.id "
        "WHERE p.kind = 'Service' GROUP BY t.id ORDER BY s DESC"
    ).fetchall()

    payments = conn.execute(
        "SELECT p.*, t.name AS tech_name, c.name AS customer_name "
        "FROM payments p "
        "LEFT JOIN technicians t ON p.technician_id = t.id "
        "LEFT JOIN complaints c ON p.complaint_id = c.id "
        "ORDER BY p.id DESC"
    ).fetchall()

    done_complaints = conn.execute(
        "SELECT c.id, c.name, c.technician_id, t.name AS tech_name "
        "FROM complaints c LEFT JOIN technicians t ON c.technician_id = t.id "
        "WHERE c.status = 'Done' ORDER BY c.id DESC"
    ).fetchall()

    technicians = conn.execute(
        "SELECT id, name, phone FROM technicians ORDER BY name"
    ).fetchall()
    conn.close()

    return render_template(
        "admin/accounts.html",
        total=total,
        this_month=this_month,
        service_total=service_total,
        subscription_total=subscription_total,
        by_mode=by_mode,
        by_tech=by_tech,
        payments=payments,
        done_complaints=done_complaints,
        technicians=technicians,
        modes=get_modes(),
        subscription_amount=get_setting("subscription_amount", ""),
        today=str(date.today()),
        error=request.args.get("error", ""),
    )


@app.route("/admin/accounts/add", methods=["POST"])
def admin_accounts_add():
    if not session.get("admin"):
        return redirect("/login")
    kind = request.form.get("kind", "")
    mode = request.form.get("mode", "")
    note = request.form.get("note", "").strip()
    paid_on = request.form.get("paid_on", "")

    try:
        amount = float(request.form.get("amount", ""))
    except ValueError:
        return redirect("/admin/accounts?error=Please enter a valid amount")
    if amount <= 0:
        return redirect("/admin/accounts?error=Amount must be more than zero")
    if mode not in get_modes() or kind not in ["Service", "Subscription"]:
        return redirect("/admin/accounts?error=Invalid choice")
    if not is_valid_date(paid_on):
        return redirect("/admin/accounts?error=Please choose a valid date")

    complaint_id = None
    technician_id = None
    conn = get_db()
    if kind == "Service":
        cid = request.form.get("complaint_id", "")
        if not cid.isdigit():
            conn.close()
            return redirect("/admin/accounts?error=Please choose a completed complaint")
        complaint_id = int(cid)
        row = conn.execute(
            "SELECT technician_id FROM complaints WHERE id = ? AND status = 'Done'",
            (complaint_id,),
        ).fetchone()
        if not row:
            conn.close()
            return redirect("/admin/accounts?error=Please choose a completed complaint")
        technician_id = row["technician_id"]
    else:
        tid = request.form.get("technician_id", "")
        if not tid.isdigit():
            conn.close()
            return redirect("/admin/accounts?error=Please choose a technician")
        technician_id = int(tid)
        exists = conn.execute(
            "SELECT id FROM technicians WHERE id = ?", (technician_id,)
        ).fetchone()
        if not exists:
            conn.close()
            return redirect("/admin/accounts?error=Please choose a technician")

    conn.execute(
        "INSERT INTO payments (kind, complaint_id, technician_id, amount, mode, note, paid_on) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (kind, complaint_id, technician_id, amount, mode, note, paid_on),
    )
    conn.commit()
    conn.close()
    return redirect("/admin/accounts")


# ---------------- Technician ----------------

@app.route("/tech/register", methods=["GET", "POST"])
def tech_register():
    message = ""
    error = ""
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        phone = request.form.get("phone", "").strip()
        password = request.form.get("password", "")
        pincodes = request.form.get("pincodes", "").replace(" ", "")
        codes = [p for p in pincodes.split(",") if p]

        if not name:
            error = "Please enter your name."
        elif not (phone.isdigit() and len(phone) == 10 and phone[0] in "6789"):
            error = "Please enter your complete 10 digit mobile number."
        elif len(password) < 6:
            error = "Password must be at least 6 characters."
        elif not codes or not all(p.isdigit() and len(p) == 6 for p in codes):
            error = "Please enter valid 6 digit pincodes, separated by commas."
        else:
            conn = get_db()
            exists = conn.execute(
                "SELECT id FROM technicians WHERE phone = ?", (phone,)
            ).fetchone()
            if exists:
                error = "This mobile number is already registered."
            else:
                conn.execute(
                    "INSERT INTO technicians (name, phone, password_hash, pincodes) "
                    "VALUES (?, ?, ?, ?)",
                    (name, phone, generate_password_hash(password), ",".join(codes)),
                )
                conn.commit()
                message = "Registered. Please wait for admin approval and subscription."
            conn.close()
    return render_template("main/tech_register.html", message=message, error=error)


@app.route("/tech/login", methods=["GET", "POST"])
def tech_login():
    error = ""
    if request.method == "POST":
        phone = request.form.get("phone", "").strip()
        password = request.form.get("password", "")
        conn = get_db()
        tech = conn.execute(
            "SELECT * FROM technicians WHERE phone = ?", (phone,)
        ).fetchone()
        conn.close()
        if not tech or not check_password_hash(tech["password_hash"], password):
            error = "Wrong mobile number or password"
        elif not tech["approved"]:
            error = "Your account is not approved yet. Please contact the admin."
        elif not tech["valid_until"] or tech["valid_until"] < str(date.today()):
            error = "Your subscription has ended. Please contact the admin to renew."
        else:
            session.clear()
            session["tech_id"] = tech["id"]
            return redirect("/tech")
    return render_template("main/tech_login.html", error=error)


@app.route("/tech/logout")
def tech_logout():
    session.clear()
    return redirect("/tech/login")


# ---------------- Technician forgot password (OTP) ----------------

@app.route("/tech/forgot", methods=["GET", "POST"])
def tech_forgot():
    error = ""
    if request.method == "POST":
        phone = request.form.get("phone", "").strip()
        conn = get_db()
        tech = conn.execute(
            "SELECT id FROM technicians WHERE phone = ?", (phone,)
        ).fetchone()
        conn.close()
        if tech:
            otp = str(secrets.randbelow(900000) + 100000)
            session.clear()
            session["otp_hash"] = generate_password_hash(otp)
            session["otp_phone"] = phone
            session["otp_time"] = time.time()
            session["otp_tries"] = 0
            send_otp(phone, otp)
        # Same answer whether or not the number exists, so nobody can
        # find out which numbers are registered.
        return redirect("/tech/reset")
    return render_template("main/tech_forgot.html", error=error)


@app.route("/tech/reset", methods=["GET", "POST"])
def tech_reset():
    error = ""
    message = ""
    if request.method == "POST":
        otp = request.form.get("otp", "").strip()
        new_password = request.form.get("new_password", "")
        phone = session.get("otp_phone")
        otp_hash = session.get("otp_hash")
        started = session.get("otp_time", 0)
        tries = session.get("otp_tries", 0)

        if not phone or not otp_hash:
            error = "Please ask for a new code first."
        elif time.time() - started > OTP_VALID_SECONDS:
            session.clear()
            error = "The code has expired. Please ask for a new code."
        elif tries >= OTP_MAX_TRIES:
            session.clear()
            error = "Too many wrong tries. Please ask for a new code."
        elif len(new_password) < 6:
            error = "New password must be at least 6 characters."
        elif not check_password_hash(otp_hash, otp):
            session["otp_tries"] = tries + 1
            error = "Wrong code. Please try again."
        else:
            conn = get_db()
            conn.execute(
                "UPDATE technicians SET password_hash = ? WHERE phone = ?",
                (generate_password_hash(new_password), phone),
            )
            conn.commit()
            conn.close()
            session.clear()
            message = "Password changed. You can login now."
    return render_template("main/tech_reset.html", error=error, message=message)


def current_tech():
    tech_id = session.get("tech_id")
    if not tech_id:
        return None
    conn = get_db()
    tech = conn.execute("SELECT * FROM technicians WHERE id = ?", (tech_id,)).fetchone()
    conn.close()
    if (not tech or not tech["approved"] or not tech["valid_until"]
            or tech["valid_until"] < str(date.today())):
        return None
    return tech


@app.route("/tech")
def tech_dashboard():
    tech = current_tech()
    if not tech:
        return redirect("/tech/login")
    codes = tech["pincodes"].split(",")
    marks = ",".join("?" * len(codes))
    conn = get_db()
    open_jobs = conn.execute(
        "SELECT * FROM complaints WHERE technician_id IS NULL "
        "AND status = 'New' AND pincode IN (" + marks + ") ORDER BY id DESC",
        codes,
    ).fetchall()
    my_jobs = conn.execute(
        "SELECT * FROM complaints WHERE technician_id = ? ORDER BY id DESC",
        (tech["id"],),
    ).fetchall()
    conn.close()
    return render_template("main/tech_dashboard.html", tech=tech,
                           open_jobs=open_jobs, my_jobs=my_jobs)


@app.route("/tech/take/<int:complaint_id>")
def tech_take(complaint_id):
    tech = current_tech()
    if not tech:
        return redirect("/tech/login")
    codes = tech["pincodes"].split(",")
    marks = ",".join("?" * len(codes))
    conn = get_db()
    conn.execute(
        "UPDATE complaints SET technician_id = ?, status = 'In Progress' "
        "WHERE id = ? AND technician_id IS NULL AND pincode IN (" + marks + ")",
        [tech["id"], complaint_id] + codes,
    )
    conn.commit()
    conn.close()
    return redirect("/tech")


@app.route("/tech/done/<int:complaint_id>")
def tech_done(complaint_id):
    tech = current_tech()
    if not tech:
        return redirect("/tech/login")
    conn = get_db()
    conn.execute(
        "UPDATE complaints SET status = 'Done' WHERE id = ? AND technician_id = ?",
        (complaint_id, tech["id"]),
    )
    conn.commit()
    conn.close()
    return redirect("/tech")


setup_db()

from security import secure
secure(app, get_db)
if __name__ == "__main__":
    # Local testing only. On PythonAnywhere the WSGI file runs the app.
    app.run(debug=False)