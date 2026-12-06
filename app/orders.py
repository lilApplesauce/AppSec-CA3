from flask import Blueprint, flash, g, redirect, render_template, url_for, abort
from .auth import login_required
from .audit import audit
from .db import get_db

bp = Blueprint("orders", __name__, url_prefix="/orders")


@bp.route("/")
@login_required
def my_orders():
    orders = get_db().execute(
        "SELECT * FROM orders WHERE user_id = ? ORDER BY created_at DESC, id DESC", (g.user["id"],)
    ).fetchall()
    return render_template("orders.html", orders=orders)


def _get_order(order_id):
    db = get_db()
    order = db.execute(
        "SELECT o.*, u.username FROM orders o JOIN users u ON u.id = o.user_id WHERE o.id = ?", (order_id,)
    ).fetchone()
    if order is None:
        abort(404)
    return order


@bp.route("/<int:order_id>")
@login_required
def detail(order_id):
    order = _get_order(order_id)
    #sec-03: Enforce order viewing permissions.
    if g.user["role"] == "customer":
        if order["user_id"] != g.user["id"]:
            abort(404)
    elif g.user["role"] not in ("staff", "admin"):
        abort(403)
    items = get_db().execute(
        "SELECT oi.*, p.name FROM order_items oi JOIN products p ON p.id = oi.product_id WHERE oi.order_id = ?",
        (order_id,),
    ).fetchall()
    return render_template("order_detail.html", order=order, items=items)


def restock_order(db, order_id):
    for item in db.execute("SELECT product_id, quantity FROM order_items WHERE order_id = ?", (order_id,)):
        db.execute(
            "UPDATE products SET stock = stock + ? WHERE id = ?", (item["quantity"], item["product_id"])
        )


@bp.route("/<int:order_id>/cancel", methods=("POST",))
@login_required
def cancel(order_id):
    #sec-03: Only customers can cancel orders.
    if g.user["role"] != "customer":
        abort(403)
    order = _get_order(order_id)
    #sec-03: Enforce order ownership.
    if order["user_id"] != g.user["id"]:
        abort(404)

    #sec-07: re-check the status and restock in one transaction.
    db = get_db()
    with db:
        db.execute("BEGIN IMMEDIATE")
        order = _get_order(order_id)
        if order["status"] not in ("pending", "paid"):
            flash("This order can no longer be cancelled.")
            return redirect(url_for("orders.detail", order_id=order_id))
        restock_order(db, order_id)
        db.execute("UPDATE orders SET status = 'cancelled' WHERE id = ?", (order_id,))
        audit("order_cancelled", order_id)
    flash("Order cancelled.")
    return redirect(url_for("orders.detail", order_id=order_id))