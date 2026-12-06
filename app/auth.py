# SEC-06: Import regular expressions for input validation
import re
import functools
import time
from urllib.parse import urlsplit

from flask import (Blueprint, abort, current_app, flash, g, redirect, render_template,
                   request, session, url_for)

from .audit import audit
from .db import get_db
from .passwords import (dummy_verify, hash_password, needs_upgrade, validate_new_password,
                        verify_password)

bp = Blueprint("auth", __name__, url_prefix="/auth")

# SEC-01 settings.
LOCKOUT_THRESHOLD = 5           # failed logins on one account ...
LOCKOUT_WINDOW = 15 * 60        # ... within this many seconds ...
LOCKOUT_DURATION = 15 * 60      # ... lock the account for this long.
IP_LIMIT = 20                   # login attempts per IP ...
IP_WINDOW = 15 * 60             # ... per this many seconds.

# One message for unknown username, wrong password, locked and disabled accounts.
LOGIN_FAILED_MESSAGE = "Incorrect username or password."
RATE_LIMIT_MESSAGE = "Too many login attempts from your network. Please try again later."


def _now():
    return time.time()


# ---------------------------------------------------------------------------
# SEC-02: session validation on every request
# ---------------------------------------------------------------------------

def _start_session(user_id, session_version, login_at=None):
    """Start a fresh authenticated session (new cookie contents), keeping the cart.

    login_at is kept on re-issue (password change) so the 8-hour absolute limit
    still counts from the original login.
    """
    cart = session.get("cart", {})
    session.clear()
    now = _now()
    session.permanent = True
    session["user_id"] = user_id
    session["sv"] = session_version
    session["login_at"] = login_at if login_at is not None else now
    session["last_seen"] = now
    session["cart"] = cart


def _bump_session_version(user_id):
    """Invalidate every existing session cookie for user_id; return the new version."""
    db = get_db()
    db.execute("UPDATE users SET session_version = session_version + 1 WHERE id = ?", (user_id,))
    db.commit()
    row = db.execute("SELECT session_version FROM users WHERE id = ?", (user_id,)).fetchone()
    return row["session_version"] if row else None


@bp.before_app_request
def load_logged_in_user():
    g.user = None
    user_id = session.get("user_id")
    if user_id is None:
        return

    now = _now()
    login_at = session.get("login_at")
    last_seen = session.get("last_seen")
    idle = current_app.config["SESSION_IDLE_TIMEOUT"].total_seconds()
    absolute = current_app.config["SESSION_ABSOLUTE_TIMEOUT"].total_seconds()

    reason = None
    if not isinstance(login_at, (int, float)) or not isinstance(last_seen, (int, float)):
        reason = "invalid"
    elif now - last_seen > idle or now - login_at > absolute:
        reason = "expired"
    else:
        user = get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if user is None or not user["is_active"] or session.get("sv") != user["session_version"]:
            reason = "revoked"

    if reason is not None:
        session.clear()
        if reason == "expired":
            flash("Your session has expired. Please log in again.")
        return

    g.user = user
    session["last_seen"] = now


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


def is_safe_next(target):
    """SEC-02: only allow a relative path on this site, e.g. '/orders/1?x=y'."""
    if not target or not isinstance(target, str):
        return False
    if "\\" in target or any(ord(c) < 32 or ord(c) == 127 for c in target):
        return False
    if not target.startswith("/") or target.startswith("//"):
        return False
    parts = urlsplit(target)
    return parts.scheme == "" and parts.netloc == ""


# ---------------------------------------------------------------------------
# SEC-01: rate limiting and lockout helpers (state kept in SQLite)
# ---------------------------------------------------------------------------

def _ip_rate_limited(db, ip, now):
    db.execute("DELETE FROM login_attempts WHERE attempted_at <= ?", (now - IP_WINDOW,))
    count = db.execute(
        "SELECT COUNT(*) FROM login_attempts WHERE ip = ? AND attempted_at > ?",
        (ip, now - IP_WINDOW),
    ).fetchone()[0]
    return count >= IP_LIMIT


def _record_failure(db, user_id, now):
    db.execute("INSERT INTO failed_logins (user_id, failed_at) VALUES (?, ?)", (user_id, now))
    count = db.execute(
        "SELECT COUNT(*) FROM failed_logins WHERE user_id = ? AND failed_at > ?",
        (user_id, now - LOCKOUT_WINDOW),
    ).fetchone()[0]
    if count >= LOCKOUT_THRESHOLD:
        db.execute("UPDATE users SET locked_until = ? WHERE id = ?", (now + LOCKOUT_DURATION, user_id))
        db.execute("DELETE FROM failed_logins WHERE user_id = ?", (user_id,))
        # SEC-08: record the lockout in the audit log.
        audit("account_lockout", user_id)


def _reset_failures(db, user_id):
    db.execute("DELETE FROM failed_logins WHERE user_id = ?", (user_id,))
    db.execute("UPDATE users SET locked_until = NULL WHERE id = ?", (user_id,))


# ---------------------------------------------------------------------------
# Views
# ---------------------------------------------------------------------------

@bp.route("/register", methods=("GET", "POST"))
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        error = None

        # SEC-06: username must be 3-30 letters, numbers or underscores.
        if not re.fullmatch(r"[A-Za-z0-9_]{3,30}", username):
            error = "Username must contain 3-30 letters, numbers or underscores."
        # SEC-06: basic email format check.
        elif not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            error = "Please enter a valid email address."
        elif not password:
            error = "Password is required."
        else:
            # SEC-01: password length and common-password policy.
            error = validate_new_password(password)
        if error is None:
            db = get_db()
            try:
                db.execute(
                    "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
                    (username, email, hash_password(password)),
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
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        db = get_db()
        now = _now()
        ip = request.remote_addr or "unknown"

        if _ip_rate_limited(db, ip, now):
            db.commit()
            flash(RATE_LIMIT_MESSAGE)
            return render_template("login.html"), 429
        db.execute("INSERT INTO login_attempts (ip, attempted_at) VALUES (?, ?)", (ip, now))

        user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        ok = False
        if user is None:
            dummy_verify(password)
        elif user["locked_until"] is not None and user["locked_until"] > now:
            dummy_verify(password)  # locked: do not check, do not count
        elif not verify_password(user["password_hash"], password):
            _record_failure(db, user["id"], now)
        elif not user["is_active"]:
            pass  # disabled: same generic failure, not counted
        else:
            ok = True

        if not ok:
            # SEC-08: record the failed login in the audit log.
            audit("login_failure", user["id"] if user is not None else None)
            db.commit()
            flash(LOGIN_FAILED_MESSAGE)
            return render_template("login.html")

        _reset_failures(db, user["id"])
        if needs_upgrade(user["password_hash"]):
            db.execute("UPDATE users SET password_hash = ? WHERE id = ?",
                       (hash_password(password), user["id"]))
        # SEC-08: record the successful login in the audit log.
        audit("login_success", user["id"], actor=user["id"])
        db.commit()

        _start_session(user["id"], user["session_version"])
        next_url = request.args.get("next")
        if not is_safe_next(next_url):
            next_url = url_for("shop.index")
        return redirect(next_url)
    return render_template("login.html")

# Secure logout by owner c change if owner a already done so --------------------------
@bp.route("/logout", methods=("POST",))
def logout():
    if g.user is not None:
        _bump_session_version(g.user["id"])
    session.clear()
    return redirect(url_for("shop.index"))


def _is_locked(db, user_id, now):
    row = db.execute("SELECT locked_until FROM users WHERE id = ?", (user_id,)).fetchone()
    return row is not None and row["locked_until"] is not None and row["locked_until"] > now


def _end_locked_session(user_id):
    """SEC-01: the account is locked, so revoke every session and send to login."""
    _bump_session_version(user_id)  # also commits any pending failure / audit rows
    session.clear()
    flash(LOGIN_FAILED_MESSAGE)
    return redirect(url_for("auth.login"))


@bp.route("/account", methods=("GET", "POST"))
@login_required
def account():
    if request.method == "POST":
        db = get_db()
        now = _now()
        user_id = g.user["id"]
        # SEC-01: a locked account may not check or change its password.
        if _is_locked(db, user_id, now):
            return _end_locked_session(user_id)

        current = request.form.get("current_password", "")
        new = request.form.get("new_password", "")
        error = None
        if not verify_password(g.user["password_hash"], current):
            # SEC-01: counts towards the same 5-in-15-minutes lockout as /auth/login.
            _record_failure(db, user_id, now)
            db.commit()
            if _is_locked(db, user_id, now):
                return _end_locked_session(user_id)
            error = "Current password is incorrect."
        elif not new:
            error = "New password is required."
        else:
            error = validate_new_password(new)
        if error:
            flash(error)
        else:
            db.execute("UPDATE users SET password_hash = ? WHERE id = ?",
                       (hash_password(new), user_id))
            # SEC-01: a successful change clears the failure counter.
            _reset_failures(db, user_id)
            db.commit()
            # Kill every existing session (including copies of this cookie),
            # then issue this browser a fresh session at the new version.
            new_version = _bump_session_version(g.user["id"])
            _start_session(g.user["id"], new_version, login_at=session.get("login_at"))
            flash("Password updated. Other sessions have been signed out.")
            return redirect(url_for("auth.account"))
    return render_template("account.html")