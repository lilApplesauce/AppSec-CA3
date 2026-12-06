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


@bp.route("/add/<int:product_id>", methods=("POST",))
def add(product_id):
    qty = request.form.get("quantity", 1, type=int)
    cart = session.get("cart", {})
    key = str(product_id)
    cart[key] = cart.get(key, 0) + qty
    session["cart"] = cart
    flash("Added to cart.")
    return redirect(request.referrer or url_for("cart.view"))


@bp.route("/update/<int:product_id>", methods=("POST",))
def update(product_id):
    qty = request.form.get("quantity", 1, type=int)
    cart = session.get("cart", {})
    key = str(product_id)
    if qty <= 0:
        cart.pop(key, None)
    else:
        cart[key] = qty
    session["cart"] = cart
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
    items, total = _cart_items()
    if not items:
        flash("Your cart is empty.")
        return redirect(url_for("shop.index"))
    if request.method == "POST":

    # -------- SEC-06: Input validation remediation --------

    # Retrieve the shipping address safely and remove
    # unnecessary leading and trailing whitespace.
        address = request.form.get("shipping_address", "").strip()

    # Shipping address must contain between 1 and 300 characters.
    # Reject invalid addresses before creating an order.
    if not 1 <= len(address) <= 300:
        flash("Shipping address must contain between 1 and 300 characters.")

        # Return without inserting an order or changing stock.
        return render_template(
            "checkout.html",
            items=items,
            total=total
        )

    # -------- End of SEC-06 remediation --------

        db = get_db()
        for it in items:
            if it["quantity"] > it["product"]["stock"]:
                flash(f"Not enough stock for {it['product']['name']}.")
                return redirect(url_for("cart.view"))
        cur = db.execute(
            "INSERT INTO orders (user_id, status, total_cents, shipping_address) VALUES (?, 'paid', ?, ?)",
            (g.user["id"], total, address),
        )
        order_id = cur.lastrowid
        for it in items:
            db.execute(
                "INSERT INTO order_items (order_id, product_id, quantity, unit_price_cents) VALUES (?, ?, ?, ?)",
                (order_id, it["product"]["id"], it["quantity"], it["product"]["price_cents"]),
            )
            db.execute("UPDATE products SET stock = stock - ? WHERE id = ?", (it["quantity"], it["product"]["id"]))
        db.commit()
        session["cart"] = {}
        flash("Payment accepted (simulated). Thank you for your order!")
        return redirect(url_for("orders.detail", order_id=order_id))
    return render_template("checkout.html", items=items, total=total)
