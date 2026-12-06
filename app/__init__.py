import os
import secrets

from flask import Flask, render_template


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
        DEBUG=os.environ.get("FLASK_DEBUG") == "1",
        DATABASE=os.path.join(app.instance_path, "store.db"),
    )
    if test_config:
        app.config.update(test_config)

    os.makedirs(app.instance_path, exist_ok=True)

    from . import db
    db.init_app(app)

    @app.after_request
    def security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' https://cdn.jsdelivr.net; "
            "script-src 'self' https://cdn.jsdelivr.net; img-src 'self' data:; "
            "object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        return response

    def safe_error(error):
        messages = {403: "Access denied", 404: "Page not found", 500: "Something went wrong"}
        return render_template("error.html", message=messages[error.code]), error.code

    for code in (403, 404, 500):
        app.register_error_handler(code, safe_error)

    from . import auth, shop, cart, orders, staff, admin
    app.register_blueprint(auth.bp)
    app.register_blueprint(shop.bp)
    app.register_blueprint(cart.bp)
    app.register_blueprint(orders.bp)
    app.register_blueprint(staff.bp)
    app.register_blueprint(admin.bp)

    @app.template_filter("money")
    def money(cents):
        return f"€{(cents or 0) / 100:.2f}"

    @app.context_processor
    def cart_count():
        from flask import session
        return {"cart_count": sum(session.get("cart", {}).values())}

    return app
