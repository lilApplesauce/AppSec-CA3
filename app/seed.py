"""Synthetic demo data only. No real people, addresses or payment details."""
from werkzeug.security import generate_password_hash
from .db import get_db

USERS = [
    ("admin", "admin@store.test", "Admin123!", "admin"),
    ("staff1", "staff1@store.test", "Staff123!", "staff"),
    ("alice", "alice@store.test", "Alice123!", "customer"),
    ("bob", "bob@store.test", "Bob123!", "customer"),
]

PRODUCTS = [
    ("Wireless Mouse", "Ergonomic 2.4 GHz wireless mouse.", "Electronics", 1999, 50),
    ("Mechanical Keyboard", "Tenkeyless keyboard with brown switches.", "Electronics", 7499, 20),
    ("USB-C Hub", "7-in-1 hub with HDMI and card reader.", "Electronics", 3499, 35),
    ("Notebook A5", "Dotted notebook, 160 pages.", "Stationery", 899, 100),
    ("Gel Pens (10 pack)", "Assorted colours, 0.5 mm.", "Stationery", 599, 80),
    ("Coffee Mug", "350 ml ceramic mug.", "Home", 1299, 40),
    ("Desk Lamp", "LED lamp with three brightness levels.", "Home", 2999, 15),
]


def seed():
    db = get_db()
    for u in USERS:
        db.execute("INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)",
                   (u[0], u[1], generate_password_hash(u[2]), u[3]))
    for p in PRODUCTS:
        db.execute("INSERT INTO products (name, description, category, price_cents, stock) VALUES (?, ?, ?, ?, ?)", p)
    # alice: order 1, bob: order 2
    db.execute("INSERT INTO orders (user_id, status, total_cents, shipping_address) VALUES (3, 'paid', 2898, '1 Test Street, Testville')")
    db.execute("INSERT INTO order_items (order_id, product_id, quantity, unit_price_cents) VALUES (1, 1, 1, 1999), (1, 4, 1, 899)")
    db.execute("INSERT INTO orders (user_id, status, total_cents, shipping_address) VALUES (4, 'shipped', 7499, '2 Sample Road, Mocktown')")
    db.execute("INSERT INTO order_items (order_id, product_id, quantity, unit_price_cents) VALUES (2, 2, 1, 7499)")
    db.execute("INSERT INTO reviews (product_id, user_id, rating, comment) VALUES (1, 3, 5, 'Great mouse, very comfortable.')")
    db.execute("INSERT INTO reviews (product_id, user_id, rating, comment) VALUES (2, 4, 4, 'Nice keyboard, a bit loud.')")
    db.commit()
