import os
from datetime import timedelta

from dotenv import load_dotenv
from flask import Flask, render_template
# SEC-05: CSRF protection on every state-changing request.
from flask_wtf.csrf import CSRFProtect


def _env_flag(name):
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")

csrf = CSRFProtect()
# ----------------------------------------------------------------------------------------

def create_app(test_config=None):
    # SEC-02: SECRET_KEY must come from the environment (or a git-ignored .env file).
    # There is deliberately no fallback value.
    load_dotenv()
    secret_key = os.environ.get("SECRET_KEY", "").strip()
    if not secret_key:
        raise RuntimeError(
            "SECRET_KEY is not set. Copy .env.example to .env and set SECRET_KEY "
            "(see README). The application will not start without it."
        )

    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(
        SECRET_KEY=secret_key,
        # SEC-08: debug only when FLASK_DEBUG=1 is set explicitly.
        DEBUG=os.environ.get("FLASK_DEBUG") == "1",
        DATABASE=os.path.join(app.instance_path, "store.db"),
        # SEC-02: session cookie hardening.
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=_env_flag("SESSION_COOKIE_SECURE"),
        # SEC-02: timeouts (enforced server-side in auth.load_logged_in_user).
        SESSION_IDLE_TIMEOUT=timedelta(minutes=15),
        SESSION_ABSOLUTE_TIMEOUT=timedelta(hours=8),
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=15),
    )
    if test_config:
        app.config.update(test_config)
#----------------------------csrf v1 remediation
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    csrf.init_app(app)
 #------------------------------------------------
    

    os.makedirs(app.instance_path, exist_ok=True)

    from . import db
    db.init_app(app)

    @app.after_request
    def security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' https://cdn.jsdelivr.net; "
            "script-src 'self' https://cdn.jsdelivr.net; img-src 'self' data:; "
            "object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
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