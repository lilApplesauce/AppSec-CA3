# SEC-06: Import regular expressions for input validation
import re
import functools
from flask import Blueprint, flash, g, redirect, render_template, request, session, url_for, abort
from werkzeug.security import check_password_hash, generate_password_hash
from .db import get_db

bp = Blueprint("auth", __name__, url_prefix="/auth")


@bp.before_app_request
def load_logged_in_user():
    user_id = session.get("user_id")
    g.user = None
    if user_id is not None:
        g.user = get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def login_required(view):
    @functools.wraps(view)
    def wrapped(**kwargs):
        if g.user is None:
            return redirect(url_for("auth.login", next=request.path))
        return view(**kwargs)
    return wrapped


def role_required(*roles):
    def decorator(view):
        @functools.wraps(view)
        def wrapped(**kwargs):
            if g.user is None:
                return redirect(url_for("auth.login", next=request.path))
            if g.user["role"] not in roles:
                abort(403)
            return view(**kwargs)
        return wrapped
    return decorator


@bp.route("/register", methods=("GET", "POST"))
def register():
    if request.method == "POST":

        # -------- SEC-06: Input validation remediation --------

        # Safely retrieve submitted fields.
        # Default values prevent errors when fields are missing.
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")

        error = None

        # Username must contain 3-30 characters.
        # Only letters, numbers and underscores are permitted.
        if not re.fullmatch(r"[A-Za-z0-9_]{3,30}", username):
            error = "Username must contain 3-30 letters, numbers or underscores."

        # Validate the basic structure of the email address.
        elif not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            error = "Please enter a valid email address."

        # Ensure the password field is not empty.
        elif not password:
            error = "Password is required."

        # -------- End of SEC-06 remediation --------
        if error is None:
            db = get_db()
            try:
                db.execute(
                    "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
                    (username, email, generate_password_hash(password)),
                )
                db.commit()
            except db.IntegrityError:
                error = "That username or email is already registered."
            else:
                flash("Account created. Please log in.")
                return redirect(url_for("auth.login"))
        flash(error)
    return render_template("register.html")


@bp.route("/login", methods=("GET", "POST"))
def login():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]
        user = get_db().execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        error = None
        if user is None or not check_password_hash(user["password_hash"], password):
            error = "Incorrect username or password."
        elif not user["is_active"]:
            error = "This account has been disabled."
        if error is None:
            cart = session.get("cart", {})
            session.clear()
            session["user_id"] = user["id"]
            session["cart"] = cart
            next_url = request.args.get("next")
            return redirect(next_url or url_for("shop.index"))
        flash(error)
    return render_template("login.html")

# Secure logout by owner c change if owner a already done so --------------------------
@bp.route("/logout", methods=("POST",))
def logout():
    session.clear()
    return redirect(url_for("shop.index"))


@bp.route("/account", methods=("GET", "POST"))
@login_required
def account():
    if request.method == "POST":
        current = request.form["current_password"]
        new = request.form["new_password"]
        if not check_password_hash(g.user["password_hash"], current):
            flash("Current password is incorrect.")
        elif not new:
            flash("New password is required.")
        else:
            db = get_db()
            db.execute("UPDATE users SET password_hash = ? WHERE id = ?",
                       (generate_password_hash(new), g.user["id"]))
            db.commit()
            flash("Password updated.")
            return redirect(url_for("auth.account"))
    return render_template("account.html")
