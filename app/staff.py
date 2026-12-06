# SEC-06: Used to reject invalid numeric prices such as NaN and infinity.
import math
#-------------------------------------------------------------------------
from flask import Blueprint, flash, redirect, render_template, request, url_for, abort
from .auth import role_required
from .audit import audit
from .db import get_db
from .orders import restock_order

bp = Blueprint("staff", __name__, url_prefix="/staff")

ORDER_TRANSITIONS = {
    "pending": ("cancelled",),
    "paid": ("shipped", "cancelled"),
    "shipped": ("delivered",),
}

SQLITE_MAX_INTEGER = 2**63 - 1


@bp.route("/products")
@role_required("staff", "admin")
def products():
    rows = get_db().execute("SELECT * FROM products ORDER BY id").fetchall()
    return render_template("staff/products.html", products=rows)


def _form_product():
    name = request.form.get("name", "").strip()
    description = request.form.get("description", "").strip()
    category = request.form.get("category", "General").strip() or "General"
    price = request.form.get("price", type=float)
    stock = request.form.get("stock", type=int)
    return name, description, category, price, stock

# -------- SEC-06: Input validation remediation --------

def _validate_product(name, description, category, price):
    """
    Validate product information on the server before
    inserting or updating records in the database.

    Returns an error message if validation fails.
    Returns None if all inputs are valid.
    """

    # Product name must contain between 1 and 100 characters.
    if not 1 <= len(name) <= 100:
        return "Product name must contain between 1 and 100 characters."

    # Product description must not exceed 2000 characters.
    if len(description) > 2000:
        return "Description cannot exceed 2000 characters."

    # Product category must not exceed 50 characters.
    if len(category) > 50:
        return "Category cannot exceed 50 characters."

    # Reject missing, non-numeric, negative and non-finite prices.
    if price is None or not math.isfinite(price) or price < 0:
        return "Price must be a valid non-negative number."

    # Prevent overflow when converting euros into integer cents.
    cents = price * 100

    if not math.isfinite(cents) or round(cents) > 9223372036854775807:
        return "Price exceeds the supported database limit."

    # All validation checks have passed.
    return None

# -------- End of SEC-06 remediation --------


@bp.route("/products/new", methods=("GET", "POST"))
@role_required("staff", "admin")
def new_product():
    if request.method == "POST":
        name, description, category, price, stock = _form_product()
        # SEC-06: validate every product field on the server.
        error = _validate_product(name, description, category, price)
        if error:
            flash(error)
        # SEC-07: stock must be a non-negative integer.
        elif stock is None or not 0 <= stock <= SQLITE_MAX_INTEGER:
            flash("Stock must be a non-negative integer within the supported range.")
        else:
            db = get_db()
            db.execute(
                "INSERT INTO products (name, description, category, price_cents, stock) VALUES (?, ?, ?, ?, ?)",
                (name, description, category, int(round(price * 100)), stock),
            )
            db.commit()
            flash("Product created.")
            return redirect(url_for("staff.products"))
    return render_template("staff/product_form.html", product=None)


@bp.route("/products/<int:product_id>/edit", methods=("GET", "POST"))
@role_required("staff", "admin")
def edit_product(product_id):
    db = get_db()

    product = db.execute(
        "SELECT * FROM products WHERE id = ?",
        (product_id,)
    ).fetchone()

    if product is None:
        abort(404)

    if request.method == "POST":
        name, description, category, price, stock = _form_product()
        # SEC-06: validate every product field on the server.
        error = _validate_product(name, description, category, price)
        if error:
            flash(error)
        # SEC-07: stock must be a non-negative integer.
        elif stock is None or not 0 <= stock <= SQLITE_MAX_INTEGER:
            flash("Stock must be a non-negative integer within the supported range.")
        else:
            db.execute(
                "UPDATE products SET name = ?, description = ?, category = ?, price_cents = ?, stock = ? WHERE id = ?",
                (name, description, category, int(round(price * 100)), stock, product_id),
            )
            db.commit()
            flash("Product updated.")

            return redirect(url_for("staff.products"))

    return render_template("staff/product_form.html", product=product)


@bp.route("/products/<int:product_id>/delete", methods=("POST",))
@role_required("staff", "admin")
def delete_product(product_id):
    db = get_db()
    in_orders = db.execute("SELECT COUNT(*) FROM order_items WHERE product_id = ?", (product_id,)).fetchone()[0]
    if in_orders:
        flash("This product appears in orders and cannot be deleted. Set its stock to 0 instead.")
    else:
        db.execute("DELETE FROM reviews WHERE product_id = ?", (product_id,))
        deleted = db.execute("DELETE FROM products WHERE id = ?", (product_id,))
        if deleted.rowcount:
            audit("product_deleted", product_id)
        db.commit()
        flash("Product deleted.")
    return redirect(url_for("staff.products"))


@bp.route("/orders")
@role_required("staff", "admin")
def orders():
    rows = get_db().execute(
        "SELECT o.*, u.username FROM orders o JOIN users u ON u.id = o.user_id ORDER BY o.created_at DESC, o.id DESC"
    ).fetchall()
    return render_template("staff/orders.html", orders=rows, transitions=ORDER_TRANSITIONS)


@bp.route("/orders/<int:order_id>/status", methods=("POST",))
@role_required("staff", "admin")
def update_status(order_id):
    status = request.form.get("status")
    db = get_db()
    with db:
        db.execute("BEGIN IMMEDIATE")
        order = db.execute("SELECT status FROM orders WHERE id = ?", (order_id,)).fetchone()
        if order is None:
            abort(404)
        if status not in ORDER_TRANSITIONS.get(order["status"], ()):
            flash("That order status transition is not permitted.")
            return redirect(url_for("staff.orders"))
        db.execute("UPDATE orders SET status = ? WHERE id = ?", (status, order_id))
        if status == "cancelled":
            restock_order(db, order_id)
        audit("order_cancelled" if status == "cancelled" else "order_status_changed", order_id)
    flash(f"Order #{order_id} updated to {status}.")
    return redirect(url_for("staff.orders"))
