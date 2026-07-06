from flask import Flask, render_template, request, redirect, session, flash
from werkzeug.security import generate_password_hash, check_password_hash
from flask_mail import Mail, Message
import sqlite3
import random
import os
import logging
from datetime import datetime

app = Flask(__name__)
app.secret_key = "cyber_defense_secret_key"
print("current folder:",os.getcwd())
print("Template folder exists:",os.path.exists("templates"))
print("index exists:",os.path.exists("templates/index.html"))
# -----------------------------
# Email Configuration
# -----------------------------
app.config['MAIL_SERVER'] = 'smtp.gmail.com'
app.config['MAIL_PORT'] = 587
app.config['MAIL_USE_TLS'] = True

# Replace with your Gmail
app.config['MAIL_USERNAME'] = "your_email@gmail.com"

# Replace with Gmail App Password
app.config['MAIL_PASSWORD'] = "your_app_password"

mail = Mail(app)

# -----------------------------
# Logging Configuration
# -----------------------------
logging.basicConfig(
    filename="security.log",
    level=logging.INFO,
    format="%(asctime)s - %(message)s"
)

# -----------------------------
# Database Connection
# -----------------------------
def get_db():
    conn = sqlite3.connect("users.db")
    conn.row_factory = sqlite3.Row
    return conn

# -----------------------------
# Initialize Database
# -----------------------------
def init_db():
    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        email TEXT UNIQUE,
        password TEXT,
        otp TEXT,
        verified INTEGER DEFAULT 0,
        failed_attempts INTEGER DEFAULT 0,
        account_locked INTEGER DEFAULT 0
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS logs(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT,
        activity TEXT,
        log_time TEXT
    )
    """)

    conn.commit()
    conn.close()

# -----------------------------
# Save Security Log
# -----------------------------
def save_log(username, activity):

    logging.info(f"{username} : {activity}")

    conn = get_db()

    conn.execute(
        "INSERT INTO logs(username,activity,log_time) VALUES(?,?,?)",
        (
            username,
            activity,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        )
    )

    conn.commit()
    conn.close()

# -----------------------------
# Send OTP
# -----------------------------
def send_otp(email):
    otp = str(random.randint(100000, 999999))

    session["otp"] = otp

    print("=" * 40)
    print("OTP for testing:", otp)
    print("=" * 40)

    # mail.send(msg)   # Keep this commented while testing

    return otp

# -----------------------------
# Home Page
# -----------------------------
@app.route("/")
def home():
    return render_template("index.html")
# -----------------------------
# Register User
# -----------------------------
@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form["username"]
        email = request.form["email"]
        password = request.form["password"]

        conn = get_db()
        cursor = conn.cursor()

        cursor.execute(
            "SELECT * FROM users WHERE username=? OR email=?",
            (username, email)
        )

        if cursor.fetchone():
            flash("Username or Email already exists!")
            conn.close()
            return redirect("/register")

        hashed_password = generate_password_hash(password)

        otp = send_otp(email)

        cursor.execute("""
            INSERT INTO users
            (username,email,password,otp,verified)
            VALUES(?,?,?,?,0)
        """,
        (username, email, hashed_password, otp))

        conn.commit()
        conn.close()

        session["verify_email"] = email

        flash("OTP has been sent to your email.")
        return redirect("/verify")

    return render_template("register.html")


# -----------------------------
# Verify OTP
# -----------------------------
@app.route("/verify", methods=["GET","POST"])
def verify():

    if request.method == "POST":

        otp = request.form["otp"]

        conn = get_db()
        cursor = conn.cursor()

        cursor.execute(
            "SELECT * FROM users WHERE email=?",
            (session["verify_email"],)
        )

        user = cursor.fetchone()

        if user and otp == user["otp"]:

            cursor.execute(
                "UPDATE users SET verified=1 WHERE email=?",
                (session["verify_email"],)
            )

            conn.commit()

            save_log(user["username"], "Email Verified")

            flash("Registration Successful")
            conn.close()

            return redirect("/login")

        flash("Invalid OTP")

    return render_template("verify_otp.html")


# -----------------------------
# Login
# -----------------------------
@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form["username"]
        password = request.form["password"]

        conn = get_db()
        cursor = conn.cursor()

        cursor.execute(
            "SELECT * FROM users WHERE username=?",
            (username,)
        )

        user = cursor.fetchone()

        if user is None:
            flash("User not found")
            conn.close()
            return redirect("/login")

        # Check if account is locked
        if user["account_locked"] == 1:
            flash("Your account has been locked after 5 failed login attempts.")
            save_log(username, "Account Locked Login Attempt")
            conn.close()
            return render_template("account_locked.html")

        # Check password
        if not check_password_hash(user["password"], password):

            attempts = user["failed_attempts"] + 1

            if attempts >= 5:

                cursor.execute("""
                    UPDATE users
                    SET failed_attempts=?,
                        account_locked=1
                    WHERE username=?
                """, (attempts, username))

                conn.commit()

                save_log(username, "Account Locked")

                flash("Account locked due to multiple failed login attempts.")

                conn.close()

                return render_template("account_locked.html")

            else:

                cursor.execute("""
                    UPDATE users
                    SET failed_attempts=?
                    WHERE username=?
                """, (attempts, username))

                conn.commit()

                save_log(username, f"Failed Login ({attempts}/5)")

                flash(f"Invalid password. Attempt {attempts} of 5")

                conn.close()

                return redirect("/login")

        # Successful login
        cursor.execute("""
            UPDATE users
            SET failed_attempts=0
            WHERE username=?
        """, (username,))

        conn.commit()

        session["user"] = username

        save_log(username, "Successful Login")

        conn.close()

        return redirect("/dashboard")

    return render_template("login.html")
# -----------------------------
# Dashboard
# -----------------------------
@app.route("/dashboard")
def dashboard():

    if "user" not in session:
        return redirect("/login")

    return render_template(
        "dashboard.html",
        username=session["user"]
    )


# -----------------------------
# Logout
# -----------------------------
@app.route("/logout")
def logout():

    if "user" in session:
        save_log(session["user"], "Logout")

    session.clear()

    return redirect("/")
# -----------------------------
# Forgot Password
# -----------------------------
@app.route("/forgot_password", methods=["GET", "POST"])
def forgot_password():

    if request.method == "POST":

        email = request.form["email"]

        conn = get_db()
        cursor = conn.cursor()

        cursor.execute(
            "SELECT * FROM users WHERE email=?",
            (email,)
        )

        user = cursor.fetchone()

        if user is None:
            flash("Email not found")
            conn.close()
            return redirect("/forgot_password")

        otp = send_otp(email)

        cursor.execute(
            "UPDATE users SET otp=? WHERE email=?",
            (otp, email)
        )

        conn.commit()
        conn.close()

        session["reset_email"] = email

        flash("OTP sent to your email")

        return redirect("/reset_password")

    return render_template("forgot_password.html")


# -----------------------------
# Reset Password
# -----------------------------
@app.route("/reset_password", methods=["GET", "POST"])
def reset_password():

    if request.method == "POST":

        otp = request.form["otp"]
        new_password = request.form["password"]

        conn = get_db()
        cursor = conn.cursor()

        cursor.execute(
            "SELECT * FROM users WHERE email=?",
            (session["reset_email"],)
        )

        user = cursor.fetchone()

        if user is None:
            flash("User not found")
            conn.close()
            return redirect("/forgot_password")

        if otp != user["otp"]:
            flash("Invalid OTP")
            conn.close()
            return redirect("/reset_password")

        hashed_password = generate_password_hash(new_password)

        cursor.execute("""
            UPDATE users
            SET password=?,
                failed_attempts=0,
                account_locked=0
            WHERE email=?
        """,
        (hashed_password, session["reset_email"]))

        conn.commit()

        save_log(user["username"], "Password Reset")

        conn.close()

        flash("Password changed successfully")

        return redirect("/login")

    return render_template("reset_password.html")

if __name__ == '__main__':
      init_db()
      app.run(host="127.0.0.1",port=5000, debug=True)
