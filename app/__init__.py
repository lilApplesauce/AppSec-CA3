import os
from flask import Flask
# csrf remediation ----------------------------------------------------------------------
from flask_wtf.csrf import CSRFProtect

csrf = CSRFProtect()
# ----------------------------------------------------------------------------------------

def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(
        SECRET_KEY="dev-secret-key",
        DATABASE=os.path.join(app.instance_path, "store.db"),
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
