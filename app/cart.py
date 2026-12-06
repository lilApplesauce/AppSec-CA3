from flask import Blueprint, flash, g, redirect, render_template, request, session, url_for
from .auth import login_required
from .db import get_db

bp = Blueprint("cart", __name__, url_prefix="/cart")


def _cart_items():
    cart = session.get("cart", {})
    if not cart:
        return [], 0
    db = get_db()
    items, total = [], 0
    for pid, qty in cart.items():
        p = db.execute("SELECT * FROM products WHERE id = ?", (int(pid),)).fetchone()
        if p:
            line = p["price_cents"] * qty
            total += line
            items.append({"product": p, "quantity": qty, "line_total": line})
    return items, total


@bp.route("/")
def view():
    items, total = _cart_items()
    return render_template("cart.html", items=items, total=total)


def _set_quantity(product_id, *, add):
    quantity = request.form.get("quantity", type=int)
    stock = get_db().execute("SELECT stock FROM products WHERE id = ?", (product_id,)).fetchone()
    cart = session.get("cart", {}).copy()
    key = str(product_id)
    if quantity is None or quantity < 1:
        flash("Quantity must be a positive integer.")
        return False

    current = cart.get(key, 0) if add else 0
    total = current + quantity
    if stock is None or total < 1 or total > stock["stock"]:
        flash("Requested quantity is unavailable.")
        return False
    cart[key] = total
    session["cart"] = cart
    return True


@bp.route("/add/<int:product_id>", methods=("POST",))
def add(product_id):
    if _set_quantity(product_id, add=True):
        flash("Added to cart.")

    # -------- SEC-06: Open redirect remediation --------

    # Do not trust the HTTP Referer header because it can
    # contain an attacker-controlled external URL.

    # Redirect only to a trusted internal application route.
    return redirect(url_for("cart.view"))

    # -------- End of SEC-06 remediation --------


@bp.route("/update/<int:product_id>", methods=("POST",))
def update(product_id):
    _set_quantity(product_id, add=False)
    return redirect(url_for("cart.view"))


@bp.route("/remove/<int:product_id>", methods=("POST",))
def remove(product_id):
    cart = session.get("cart", {})
    cart.pop(str(product_id), None)
    session["cart"] = cart
    return redirect(url_for("cart.view"))


@bp.route("/checkout", methods=("GET", "POST"))
@login_required
def checkout():
    cart = session.get("cart", {})
    if not cart:
        flash("Your cart is empty.")
        return redirect(url_for("shop.index"))
    if request.method == "GET":
        items, total = _cart_items()
        return render_template("checkout.html", items=items, total=total)

    address = request.form.get("shipping_address", "").strip()
    # SEC-06: shipping address must be 1-300 characters.
    if not 1 <= len(address) <= 300:
        flash("Shipping address must contain between 1 and 300 characters.")
        items, total = _cart_items()
        return render_template("checkout.html", items=items, total=total)

    db = get_db()
    with db:
        db.execute("BEGIN IMMEDIATE")
        items, total = _cart_items()
        if len(items) != len(cart) or any(
            type(item["quantity"]) is not int
            or not 1 <= item["quantity"] <= item["product"]["stock"]
            for item in items
        ):
            flash("An item is unavailable in the requested quantity.")
            return redirect(url_for("cart.view"))

        order_id = db.execute(
            "INSERT INTO orders (user_id, status, total_cents, shipping_address) VALUES (?, 'paid', ?, ?)",
            (g.user["id"], total, address),
        ).lastrowid
        for item in items:
            product = item["product"]
            quantity = item["quantity"]
            db.execute(
                "INSERT INTO order_items (order_id, product_id, quantity, unit_price_cents) VALUES (?, ?, ?, ?)",
                (order_id, product["id"], quantity, product["price_cents"]),
            )
            db.execute("UPDATE products SET stock = stock - ? WHERE id = ?", (quantity, product["id"]))

    session["cart"] = {}
    flash("Payment accepted (simulated). Thank you for your order!")
    return redirect(url_for("orders.detail", order_id=order_id))
