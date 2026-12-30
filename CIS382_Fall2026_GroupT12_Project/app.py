import hashlib
import math

import os
import re

import secrets

import sqlite3
import time
from datetime import datetime
from functools import wraps
import boto3


ses = boto3.client("ses", region_name=os.environ.get("AWS_REGION", "eu-north-1"))
from flask import (Flask, flash, jsonify, redirect, render_template, request, session,
        url_for)
app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", secrets.token_hex(32))
dppath = os.environ.get('DB_PATH') or os.path.join(os.path.dirname(os.path.abspath(__file__)), "example.db")
senderL = os.environ.get("senderL", "")
senderNAME = os.environ.get("senderNAME", "Accounting App")

otpttL =5*60        
otp_max_attempts =5   
RESEND_WAIT = 60

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

def db():
    conn = sqlite3.connect(dppath)
   
    conn.row_factory = sqlite3.Row
    
    return conn
def init_db():
    conn = db()
    conn.executescript('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            age INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS otps (
            email TEXT PRIMARY KEY,
            code_hash TEXT NOT NULL,
            expires_at REAL NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            last_sent REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS transactions (
            id INTEGER PRIMARY KEY,
            email TEXT NOT NULL,
            type TEXT NOT NULL CHECK (type IN ('income','expense')),
            title TEXT NOT NULL,
            amount REAL NOT NULL,
            created_at TEXT NOT NULL
        );
    ''')
    conn.commit()
    conn.close()

def Hash_Code(email, code):
    return hashlib.sha256(f"{email}:{code}:{app.secret_key}".encode()).hexdigest()

def send_OTP_email(email, code):


    if not senderL:
        print(f"[DEV] OTP for {email}: {code}")
        return False, "لم يتم ضبط senderL، تم طباعة الرمز في الطرفية فقط."

    html = f"""
    <div style="background:#05070d;padding:32px;font-family:Arial,sans-serif;color:#e8eefc">
      <div style="max-width:420px;margin:auto;background:#0b1020;border:1px solid #1d2a4d;
                  border-radius:16px;padding:32px;text-align:center">
        <h2 style="color:#4c8dff;margin:0 0 8px">رمز التحقق</h2>
        <p style="color:#8fa0c8;margin:0 0 24px">استخدم الرمز التالي لتسجيل الدخول</p>
        <div style="font-size:36px;letter-spacing:10px;font-weight:700;color:#fff;
                    background:#111a33;border-radius:12px;padding:16px">{code}</div>
        <p style="color:#8fa0c8;margin-top:24px;font-size:13px">صالح لمدة 5 دقائق. إذا لم تطلبه تجاهل الرسالة.</p>
      </div>
    </div>"""
    try:
        ses.send_email(
            Source=f"{senderNAME} <{senderL}>",
            Destination={"ToAddresses": [email]},
            Message={
                "Subject": {"Data": "رمز التحقق الخاص بك", "Charset": "UTF-8"},
                "Body": {"Html": {"Data": html, "Charset": "UTF-8"}},
            },
        )
        return True, "تم إرسال الرمز إلى الايميل."
    except Exception as e:
        print("[SES error]", e)
        return False, "تعذر إرسال ال otp."

def Create_send_OTP(email):
    code = f"{secrets.randbelow(1_000_000):06d}"
    
    now = time.time()
    conn = db()
    
    conn.execute(
        '''INSERT INTO otps (email, code_hash, expires_at, attempts, last_sent)
           VALUES (?,?,?,0,?)
           ON CONFLICT(email) DO UPDATE SET code_hash=excluded.code_hash,
           expires_at=excluded.expires_at, attempts=0, last_sent=excluded.last_sent''',
        (email, Hash_Code(email, code), now + otpttL, now))
    conn.commit()
    conn.close()
    return send_OTP_email(email, code)



def login_required(view):
    
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not session.get("email"):
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapper



@app.route("/", methods=["GET"])
def home():
    return redirect(url_for("accounting" if session.get("email") else "login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("email"):
        return redirect(url_for("accounting"))
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        if not EMAIL_RE.match(email):
            flash("أدخل بريداً إلكترونياً صحيحاً.", "error")
            return render_template("login.html")

        conn = db()
        row = conn.execute("SELECT last_sent FROM otps WHERE email=?", (email,)).fetchone()
        conn.close()
        if row and time.time() - row["last_sent"] < RESEND_WAIT:
            wait = int(RESEND_WAIT - (time.time() - row["last_sent"]))
            flash(f"انتظر {wait} ثانية قبل طلب رمز جديد.", "error")
            return render_template("login.html")

        ok, msg = Create_send_OTP(email)
        session["pending_email"] = email
        flash(msg, "success" if ok else "error")
        return redirect(url_for("verify"))
    return render_template("login.html")


@app.route("/verify", methods=["GET", "POST"])

def verify():
    email = session.get("pending_email")
    
    
    if not email:
        return redirect(url_for("login"))

    if request.method == "POST":
        code = request.form.get("code", "").strip()
        conn = db()
        row = conn.execute("SELECT * FROM otps WHERE email=?", (email,)).fetchone()

        if not row or time.time() > row["expires_at"]:
            conn.close()
            flash ("انتهت صلاحية ال otp", "error")
            return render_template("verify.html", email=email)

        if row["attempts"] >= otp_max_attempts:
            conn.close()
            flash("تجاوزت عدد المحاولات اعد المحاولة", "error")
            return render_template("verify.html", email=email)

        if secrets.compare_digest(row["code_hash"], Hash_Code(email, code)):
            conn.execute("DELETE FROM otps WHERE email=?", (email,))
            conn.commit()
            conn.close()
            session.clear()
            session["email"] = email
            return redirect(url_for("accounting"))

        conn.execute("UPDATE otps SET attempts = attempts + 1 WHERE email=?", (email,))
        conn.commit()
        conn.close()
        flash("الرمز غير صحيح.", "error")
    return render_template("verify.html", email=email)

@app.route("/resend", methods=["POST"])
def resend():
    email = session.get("pending_email")
    
    if not email:
        return redirect(url_for("login"))
    conn = db()
    
    row = conn.execute("SELECT last_sent FROM otps WHERE email=?", (email,)).fetchone()
    conn.close()
    
    if row and time.time() - row["last_sent"] < RESEND_WAIT:
        wait = int(RESEND_WAIT - (time.time() - row["last_sent"]))
        flash(f"انتظر {wait} ثانية قبل إعادة الإرسال.", "error")
    else:
        ok, msg = Create_send_OTP(email)
        flash(msg, "success" if ok else "error")
    return redirect(url_for("verify"))

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/accounting")
@login_required

def accounting():
    conn = db()
    rows = conn.execute(
        "SELECT * FROM transactions WHERE email=? ORDER BY id DESC",
        (session["email"],)).fetchall()
    conn.close()
    income = sum(r["amount"] for r in rows if r["type"] == "income")
    expense = sum(r["amount"] for r in rows if r["type"] == "expense")
    return render_template("accounting.html", rows=rows, income=income,
                           expense=expense, balance=income - expense)


@app.route("/accounting/add", methods=["POST"])
@login_required
def add_transaction():
    t_type = request.form.get("type")
    title = request.form.get("title", "").strip()
    try:
        amount = float(request.form.get("amount", ""))
    except ValueError:
        amount = 0
    if t_type not in ("income", "expense") or not title or not math.isfinite(amount) or amount <= 0:
        flash("تحقق من بيانات العملية.", "error")
        return redirect(url_for("accounting"))
    conn = db()
    
    
    
    
    conn.execute(
        "INSERT INTO transactions (email, type, title, amount, created_at) VALUES (?,?,?,?,?)",
        (session["email"], t_type, title, amount,
         datetime.now().strftime("%Y-%m-%d %H:%M")))
    conn.commit()
    conn.close()
    return redirect(url_for("accounting"))


@app.route("/accounting/delete/<int:tid>", methods=["POST"])
@login_required
def delete_transaction(tid):
    conn = db()
    conn.execute("DELETE FROM transactions WHERE id=? AND email=?", (tid, session["email"]))
    conn.commit()
    conn.close()
    return redirect(url_for("accounting"))




# ---------------------- JSON API ----------------------

def api_login_required(view):
    """مثل login_required لكن يرجع خطأ JSON بدل التحويل لصفحة الدخول."""
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not session.get("email"):
            return jsonify(error="login required"), 401
        return view(*args, **kwargs)
    return wrapper


@app.route("/api/transactions", methods=["GET"])
@api_login_required
def api_list_transactions():
    conn = db()
    rows = conn.execute(
        "SELECT id, type, title, amount, created_at FROM transactions WHERE email=? ORDER BY id DESC",
        (session["email"],)).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route("/api/transactions", methods=["POST"])
@api_login_required
def api_add_transaction():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="JSON body required"), 400
    t_type = data.get("type")
    title = str(data.get("title") or "").strip()
    try:
        amount = float(data.get("amount"))
    except (TypeError, ValueError, OverflowError):
        amount = 0
    if t_type not in ("income", "expense") or not title or not math.isfinite(amount) or amount <= 0:
        return jsonify(error="invalid transaction"), 400
    created_at = datetime.now().strftime("%Y-%m-%d %H:%M")
    conn = db()
    cur = conn.execute(
        "INSERT INTO transactions (email, type, title, amount, created_at) VALUES (?,?,?,?,?)",
        (session["email"], t_type, title, amount, created_at))
    conn.commit()
    conn.close()
    return jsonify(id=cur.lastrowid, type=t_type, title=title,
                   amount=amount, created_at=created_at), 201


@app.route("/api/transactions/<int:tid>", methods=["DELETE"])
@api_login_required
def api_delete_transaction(tid):
    conn = db()
    cur = conn.execute("DELETE FROM transactions WHERE id=? AND email=?", (tid, session["email"]))
    conn.commit()
    conn.close()
    if cur.rowcount == 0:
        return jsonify(error="not found"), 404
    return jsonify(deleted=tid)


@app.route("/api/summary", methods=["GET"])
@api_login_required
def api_summary():
    conn = db()
    rows = conn.execute("SELECT type, amount FROM transactions WHERE email=?",
                        (session["email"],)).fetchall()
    conn.close()
    income = sum(r["amount"] for r in rows if r["type"] == "income")
    expense = sum(r["amount"] for r in rows if r["type"] == "expense")
    return jsonify(income=income, expense=expense, balance=income - expense)


def read_user_form():
    
    
    
    name = request.form.get("name", "").strip()
    try:
        age = int(request.form.get("age", ""))
    
    
    except ValueError:
        return None
    if not name or not 1 <= age <= 120:
        return None
    return name, age


def calculate_user_stats(users):
    ages = [u["age"] for u in users if isinstance(u["age"], int)]
    return {
        "count": len(users),
        "average": round(sum(ages) / len(ages), 1) if ages else 0,
        "youngest": min(ages) if ages else 0,
        "oldest": max(ages) if ages else 0,
    }


@app.route("/users")
@login_required
def users_page():
    conn = db()
    users = conn.execute("SELECT * FROM users").fetchall()
    conn.close()
    return render_template("index.html", users=users, stats=calculate_user_stats(users))


@app.route("/add_user", methods=["POST"])
@login_required
def add_user_route():
    data = read_user_form()
    if data is None:
        flash("ادخل اسما صحيحا وعمرا صحيحا", "error")
        return redirect(url_for("users_page"))
    conn = db()
    
    conn.execute("INSERT INTO users (name, age) VALUES (?,?)", data)
    conn.commit()
    
    
    conn.close()
    return redirect(url_for("users_page"))


@app.route("/update_user/<int:id>", methods=["GET", "POST"])
@login_required
def update_user_route(id):
    
    
    if request.method == "POST":
        data = read_user_form()
        if data is None:
            flash("ادخل اسما صحيحا وعمرا صحيحا", "error")
            return redirect(url_for("update_user_route", id=id))
        conn = db()
        conn.execute("UPDATE users SET name=?, age=? WHERE id=?", (*data, id))
        conn.commit()
        conn.close()
        return redirect(url_for("users_page"))
    conn = db()
    user = conn.execute("SELECT * FROM users WHERE id=?", (id,)).fetchone()
    conn.close()
    if user is None:
        return redirect(url_for("users_page"))
    return render_template("update_user.html", user=user)


@app.route("/delete_user/<int:id>", methods=["POST"])
@login_required
def delete_user_route(id):
    conn = db()
    
    conn.execute("DELETE FROM users WHERE id=?", (id,))
    conn.commit()
    conn.close()
    
    
    return redirect(url_for("users_page"))
init_db()
if __name__ == "__main__":
    app.run(debug=True)
