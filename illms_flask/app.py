from flask import Flask, render_template, redirect, url_for, request, flash, session
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash, check_password_hash
import pyotp

# ------------------------------------------------
# Flask App Setup
# ------------------------------------------------
app = Flask(__name__)
app.config['SECRET_KEY'] = 'supersecretkey'  # change in production
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///instance/illms.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = "login"

# ------------------------------------------------
# Database Models
# ------------------------------------------------
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(150))
    email = db.Column(db.String(150), unique=True)
    password = db.Column(db.String(256))
    role = db.Column(db.String(50), default="Registered User")  # Registered User | Library Admin | Library Manager
    mfa_enabled = db.Column(db.Boolean, default=False)
    mfa_secret = db.Column(db.String(16), nullable=True)

class Book(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(256))
    author = db.Column(db.String(256))
    year = db.Column(db.String(4))
    available = db.Column(db.Boolean, default=True)

# You can add Loan, Request, Recommendation models later

# ------------------------------------------------
# Login Manager
# ------------------------------------------------
@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# ------------------------------------------------
# Routes
# ------------------------------------------------
@app.route("/")
def index():
    return render_template("index.html")

# ---------------- Login & Register ----------------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name")
        email = request.form.get("email")
        password = request.form.get("password")

        hashed_pw = generate_password_hash(password)
        new_user = User(name=name, email=email, password=hashed_pw)
        db.session.add(new_user)
        db.session.commit()

        flash("Account created successfully! Please login.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email")
        password = request.form.get("password")

        user = User.query.filter_by(email=email).first()
        if not user or not check_password_hash(user.password, password):
            flash("Invalid login credentials", "danger")
            return redirect(url_for("login"))

        # If MFA is enabled, check OTP before logging in
        if user.mfa_enabled:
            session["pending_user"] = user.id
            return redirect(url_for("mfa_verify"))

        login_user(user)
        return redirect(url_for("dashboard"))

    return render_template("login.html")

@app.route("/mfa_verify", methods=["GET", "POST"])
def mfa_verify():
    if request.method == "POST":
        otp = request.form.get("otp")
        user = User.query.get(session["pending_user"])
        totp = pyotp.TOTP(user.mfa_secret)

        if totp.verify(otp):
            login_user(user)
            session.pop("pending_user", None)
            flash("MFA verified successfully!", "success")
            return redirect(url_for("dashboard"))
        else:
            flash("Invalid OTP, try again.", "danger")

    return render_template("mfa_verify.html")

@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("index"))

# ---------------- Dashboards ----------------
@app.route("/dashboard")
@login_required
def dashboard():
    if current_user.role == "Library Admin":
        return redirect(url_for("admin_dashboard"))
    elif current_user.role == "Library Manager":
        return redirect(url_for("manager_dashboard"))
    return render_template("dashboard.html")  # Registered User

@app.route("/admin")
@login_required
def admin_dashboard():
    if current_user.role != "Library Admin":
        flash("Access denied", "danger")
        return redirect(url_for("dashboard"))
    return render_template("admin.html")

@app.route("/manager")
@login_required
def manager_dashboard():
    if current_user.role != "Library Manager":
        flash("Access denied", "danger")
        return redirect(url_for("dashboard"))
    return render_template("manager.html")

# ---------------- Search Books ----------------
@app.route("/search", methods=["GET", "POST"])
@login_required
def search():
    if request.method == "POST":
        query = request.form.get("query")
        results = Book.query.filter(Book.title.contains(query)).all()
        return render_template("search.html", results=results)
    return render_template("search.html", results=None)

# ------------------------------------------------
# Main Runner
# ------------------------------------------------
if __name__ == "__main__":
    with app.app_context():
        db.create_all()

        # Auto-seed only if no users exist
        if not User.query.first():
            from werkzeug.security import generate_password_hash

            # Add test users
            users = [
                User(name="Alice Student", email="alice@example.com",
                     password=generate_password_hash("student123"), role="Registered User"),
                User(name="Bob Admin", email="admin@example.com",
                     password=generate_password_hash("admin123"), role="Library Admin"),
                User(name="Carol Manager", email="manager@example.com",
                     password=generate_password_hash("manager123"), role="Library Manager"),
            ]
            db.session.add_all(users)

            # Add sample books
            books = [
                Book(title="Introduction to Python", author="Guido van Rossum", year="2010", available=True),
                Book(title="Flask Web Development", author="Miguel Grinberg", year="2018", available=True),
                Book(title="Data Science Handbook", author="Jake VanderPlas", year="2016", available=False),
                Book(title="Algorithms Unlocked", author="Thomas H. Cormen", year="2013", available=True),
                Book(title="Artificial Intelligence Basics", author="Tom Taulli", year="2020", available=False),
            ]
            db.session.add_all(books)

            db.session.commit()
            print("✅ Database seeded with test users and books.")

    app.run(debug=True)
 # create database tables
    app.run(debug=True)
