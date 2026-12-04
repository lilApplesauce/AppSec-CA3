from flask import Blueprint, flash, g, redirect, render_template, request, url_for
from .auth import role_required
from .db import get_db

bp = Blueprint("admin", __name__, url_prefix="/admin")

ROLES = ["customer", "staff", "admin"]


@bp.route("/users")
@role_required("admin")
def users():
    rows = get_db().execute("SELECT * FROM users ORDER BY id").fetchall()
    return render_template("admin/users.html", users=rows, roles=ROLES)


@bp.route("/users/<int:user_id>/role", methods=("POST",))
@role_required("admin")
def set_role(user_id):
    role = request.form.get("role")
    db = get_db()
    db.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
    db.commit()
    flash("Role updated.")
    return redirect(url_for("admin.users"))


@bp.route("/users/<int:user_id>/toggle", methods=("POST",))
@role_required("admin")
def toggle_active(user_id):
    db = get_db()
    # SEC-02: bumping session_version revokes every existing session of this user.
    db.execute(
        "UPDATE users SET is_active = 1 - is_active, session_version = session_version + 1 WHERE id = ?",
        (user_id,),
    )
    db.commit()
    flash("Account status changed.")
    return redirect(url_for("admin.users"))
