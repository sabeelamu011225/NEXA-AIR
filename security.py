"""Security for NEXA AIR: CSRF, safe OTP reset, login limits, cookies."""
import hmac
import os
import re
import secrets
import time

from flask import abort, redirect, render_template, request, session
from werkzeug.security import check_password_hash, generate_password_hash

OTP_VALID = 300          # seconds
OTP_TRIES = 5            # wrong tries per code
OTP_PER_HOUR = 3         # codes per phone per hour
LOGIN_TRIES = 5          # attempts in LOGIN_WINDOW
LOGIN_WINDOW = 900       # seconds

# Links that change data
ACTION = r"/(?:update|admin/block|admin/settings/mode/delete|tech/take|tech/done)/"


def token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(32)
    return session["csrf"]


def secure(app, get_db):
    app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["SESSION_COOKIE_SECURE"] = os.environ.get("COOKIE_SECURE") == "1"

    conn = get_db()
    conn.execute("CREATE TABLE IF NOT EXISTS otps (phone TEXT PRIMARY KEY, "
                 "otp_hash TEXT, created REAL, tries INTEGER, "
                 "window_start REAL, sends INTEGER)")
    conn.execute("CREATE TABLE IF NOT EXISTS login_attempts "
                 "(key TEXT PRIMARY KEY, started REAL, count INTEGER)")
    conn.commit()
    conn.close()

    def login_key():
        if request.path == "/login":
            # PythonAnywhere sends the visitor's address in X-Real-IP
            return "admin:" + request.headers.get("X-Real-IP", request.remote_addr or "")
        return "tech:" + request.form.get("phone", "").strip()

    @app.before_request
    def protect():
        if request.method == "POST" or re.match(ACTION, request.path):
            sent = request.form.get("csrf_token") or request.args.get("t", "")
            saved = session.get("csrf", "")
            if not saved or not hmac.compare_digest(sent.encode(), saved.encode()):
                abort(400, "Page expired. Go back, refresh and try again.")

        if request.method == "POST" and request.path in ("/login", "/tech/login"):
            key, now = login_key(), time.time()
            conn = get_db()
            conn.execute("DELETE FROM login_attempts WHERE started < ?",
                         (now - LOGIN_WINDOW,))
            conn.execute("INSERT OR IGNORE INTO login_attempts VALUES (?, ?, 0)",
                         (key, now))
            allowed = conn.execute(
                "UPDATE login_attempts SET count = count + 1 "
                "WHERE key = ? AND count < ?", (key, LOGIN_TRIES)).rowcount
            conn.commit()
            conn.close()
            if not allowed:
                abort(429, "Too many tries. Please wait 15 minutes.")

    @app.after_request
    def finish(response):
        # A redirect after login means the password was correct
        if (request.method == "POST" and request.path in ("/login", "/tech/login")
                and response.status_code == 302):
            conn = get_db()
            conn.execute("DELETE FROM login_attempts WHERE key = ?", (login_key(),))
            conn.commit()
            conn.close()

        # Add the CSRF token to every POST form and action link
        if response.mimetype == "text/html" and response.status_code == 200:
            html = response.get_data(as_text=True)
            html = re.sub(
                r'<form\b[^>]*method="POST"[^>]*>',
                lambda m: m.group(0) + '<input type="hidden" name="csrf_token" value="'
                + token() + '">',
                html, flags=re.I)
            html = re.sub(
                r'href="(' + ACTION + r'[^"?]*)"',
                lambda m: 'href="' + m.group(1) + "?t=" + token() + '"',
                html)
            response.set_data(html)
            response.headers["Cache-Control"] = "no-store"

        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "same-origin"
        return response

    def tech_forgot():
        if request.method == "GET":
            return render_template("main/tech_forgot.html", error="")
        phone = request.form.get("phone", "").strip()
        now = time.time()
        conn = get_db()
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("SELECT 1 FROM technicians WHERE phone = ?", (phone,)).fetchone():
            row = conn.execute("SELECT * FROM otps WHERE phone = ?", (phone,)).fetchone()
            fresh = not row or now - row["window_start"] > 3600
            sends = 0 if fresh else row["sends"]
            if sends < OTP_PER_HOUR:
                otp = str(secrets.randbelow(900000) + 100000)
                conn.execute(
                    "INSERT OR REPLACE INTO otps VALUES (?, ?, ?, 0, ?, ?)",
                    (phone, generate_password_hash(otp), now,
                     now if fresh else row["window_start"], sends + 1))
                # Replace with SMS sending later
                print("OTP for " + phone + " is " + otp, flush=True)
        conn.commit()
        conn.close()
        session["otp_phone"] = phone
        return redirect("/tech/reset")

    def tech_reset():
        error = message = ""
        if request.method == "POST":
            phone = session.get("otp_phone", "")
            otp = request.form.get("otp", "").strip()
            password = request.form.get("new_password", "")
            if len(password) < 6:
                error = "New password must be at least 6 characters."
            else:
                conn = get_db()
                # Count the try first, inside the database
                counted = conn.execute(
                    "UPDATE otps SET tries = tries + 1 WHERE phone = ? "
                    "AND tries < ? AND created > ? AND otp_hash IS NOT NULL",
                    (phone, OTP_TRIES, time.time() - OTP_VALID)).rowcount
                conn.commit()
                row = conn.execute("SELECT otp_hash FROM otps WHERE phone = ?",
                                   (phone,)).fetchone()
                if counted and check_password_hash(row["otp_hash"], otp):
                    conn.execute("UPDATE technicians SET password_hash = ? WHERE phone = ?",
                                 (generate_password_hash(password), phone))
                    conn.execute("UPDATE otps SET otp_hash = NULL WHERE phone = ?", (phone,))
                    conn.commit()
                    session.pop("otp_phone", None)
                    message = "Password changed. You can login now."
                else:
                    error = "Wrong or expired code. Please try again or ask for a new code."
                conn.close()
        return render_template("main/tech_reset.html", error=error, message=message)

    # Use these safe versions instead of the old ones in app.py
    app.view_functions["tech_forgot"] = tech_forgot
    app.view_functions["tech_reset"] = tech_reset