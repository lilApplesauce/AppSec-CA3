import os
from datetime import timedelta

from dotenv import load_dotenv
from flask import Flask


def _env_flag(name):
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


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

    os.makedirs(app.instance_path, exist_ok=True)

    from . import db
    db.init_app(app)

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
