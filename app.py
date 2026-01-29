from flask import Flask, render_template, request, redirect, session
import sqlite3
import os
import bcrypt

app = Flask(__name__)
app.secret_key = "supersecret"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "database.db")

def get_db():
    return sqlite3.connect(DB_PATH)


@app.route("/", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        db = get_db()
        cursor = db.cursor()
        cursor.execute(
            "SELECT password, role FROM users WHERE username=?",
            (username,)
        )
        user = cursor.fetchone()

        if user and bcrypt.checkpw(password.encode(), user[0]):
            session["role"] = user[1]
            if user[1] == "patient":
                return redirect("/patient")
            elif user[1] == "doctor":
                return redirect("/doctor")
            else:
                return redirect("/admin")

        user = cursor.fetchone()

        if user:
            session["role"] = user[0]
            if user[0] == "patient":
                return redirect("/patient")
            elif user[0] == "doctor":
                return redirect("/doctor")
            else:
                return redirect("/admin")

        return "Invalid Login"

    return render_template("login.html")

@app.route("/patient")
def patient():
    if session.get("role") != "patient":
        return "Access Denied"
    return render_template("patient.html")

@app.route("/doctor")
def doctor():
    if session.get("role") != "doctor":
        return "Access Denied"
    return render_template("doctor.html")

@app.route("/admin")
def admin():
    if session.get("role") != "admin":
        return "Access Denied"
    return render_template("admin.html")

@app.route("/debug-users")
def debug_users():
    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT username, password, role FROM users")
    return str(cursor.fetchall())

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        role = request.form["role"]

        # Hash password with salt
        hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt())

        db = get_db()
        cursor = db.cursor()
        cursor.execute(
            "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
            (username, hashed, role)
        )
        db.commit()

        return redirect("/")

    return render_template("register.html")


app.run(debug=True)
