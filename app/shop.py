from flask import Blueprint, flash, g, redirect, render_template, request, url_for, abort
from .auth import login_required
from .db import get_db

bp = Blueprint("shop", __name__)


@bp.route("/")
def index():
    db = get_db()
    q = request.args.get("q", "").strip()
    category = request.args.get("category", "").strip()

    # -------- SEC-06: Existing SQL injection protection --------

    # Build the SQL statement using fixed SQL clauses.
    # User-supplied values are stored separately in parameters.
    sql = "SELECT * FROM products WHERE 1=1"
    params = []

    if q:
        # Use placeholders instead of concatenating user input
        # directly into the SQL statement.
        sql += " AND (name LIKE ? OR description LIKE ?)"
        params += [f"%{q}%", f"%{q}%"]

    if category:
        # Parameterised category filtering.
        sql += " AND category = ?"
        params.append(category)

    sql += " ORDER BY name"

    # Execute the query with separate parameters.
    # SQLite treats user input as data rather than SQL syntax.
    products = db.execute(sql, params).fetchall()

    # -------- End of SEC-06 security review --------

    categories = [
        r["category"] for r in db.execute(
            "SELECT DISTINCT category FROM products ORDER BY category"
        )
    ]

    return render_template(
        "index.html",
        products=products,
        categories=categories,
        q=q,
        category=category
    )


@bp.route("/product/<int:product_id>")
def product(product_id):
    db = get_db()
    p = db.execute("SELECT * FROM products WHERE id = ?", (product_id,)).fetchone()
    if p is None:
        abort(404)
    reviews = db.execute(
        "SELECT r.*, u.username FROM reviews r JOIN users u ON u.id = r.user_id "
        "WHERE r.product_id = ? ORDER BY r.created_at DESC", (product_id,)
    ).fetchall()
    return render_template("product.html", product=p, reviews=reviews)


@bp.route("/product/<int:product_id>/review", methods=("POST",))
@login_required
def add_review(product_id):
    rating = request.form.get("rating", type=int)
    comment = request.form.get("comment", "").strip()

    # -------- SEC-06: Input validation remediation --------

    # Validate rating on the server to prevent manipulated requests.
    if rating is None or not 1 <= rating <= 5:
        flash("Rating must be an integer between 1 and 5.")

    # Enforce the permitted review length.
    elif not 1 <= len(comment) <= 1000:
        flash("Review must contain between 1 and 1000 characters.")

    # -------- End of SEC-06 remediation --------

    else:
        db = get_db()
        db.execute(
            "INSERT INTO reviews (product_id, user_id, rating, comment) VALUES (?, ?, ?, ?)",
            (product_id, g.user["id"], rating, comment)
        )
        db.commit()
        flash("Review posted.")

    return redirect(url_for("shop.product", product_id=product_id))


@bp.route("/review/<int:review_id>/edit", methods=("GET", "POST"))
@login_required
def edit_review(review_id):
    db = get_db()
    review = db.execute(
        "SELECT * FROM reviews WHERE id = ?",
        (review_id,)
    ).fetchone()

    if review is None:
        abort(404)

    #sec-04: Enforce review ownership.
    if review["user_id"] != g.user["id"]:
        abort(403)

    if request.method == "POST":
        rating = request.form.get("rating", type=int)
        comment = request.form.get("comment", "").strip()

        # -------- SEC-06: Input validation remediation --------------------------------------------------------

        # Reject invalid ratings before updating the database.
        if rating is None or not 1 <= rating <= 5:
            flash("Rating must be an integer between 1 and 5.")
            return render_template("review_edit.html", review=review)

        # Reject empty or excessively long review comments.
        if not 1 <= len(comment) <= 1000:
            flash("Review must contain between 1 and 1000 characters.")
            return render_template("review_edit.html", review=review)

        # -------- End of SEC-06 remediation ------------------------------------------------------------------

        db.execute(
            "UPDATE reviews SET rating = ?, comment = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
            (rating, comment, review_id)
        )
        db.commit()
        flash("Review updated.")

        return redirect(
            url_for("shop.product", product_id=review["product_id"])
        )

    return render_template("review_edit.html", review=review)


@bp.route("/review/<int:review_id>/delete", methods=("POST",))
@login_required
def delete_review(review_id):
    db = get_db()
    review = db.execute("SELECT * FROM reviews WHERE id = ?", (review_id,)).fetchone()
    if review is None:
        abort(404)
        
    #sec-04: Enforce review ownership.
    if review["user_id"] != g.user["id"]:
        abort(403)

    db.execute("DELETE FROM reviews WHERE id = ?", (review_id,))
    db.commit()
    flash("Review deleted.")
    return redirect(url_for("shop.product", product_id=review["product_id"]))
