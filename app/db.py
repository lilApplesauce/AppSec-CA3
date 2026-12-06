import sqlite3
import click
from flask import current_app, g
from flask.cli import with_appcontext


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
        g.db.execute("PRAGMA recursive_triggers = ON")
    return g.db


def close_db(e=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = get_db()
    with current_app.open_resource("schema.sql") as f:
        db.executescript(f.read().decode("utf8"))


@click.command("init-db")
@with_appcontext
def init_db_command():
    """Clear existing data and create new tables."""
    init_db()
    click.echo("Initialised the database.")


@click.command("seed")
@with_appcontext
def seed_command():
    """Reset the database and load synthetic demo data."""
    from .seed import seed
    init_db()
    seed()
    click.echo("Database reset and seeded with synthetic data.")


def init_app(app):
    app.teardown_appcontext(close_db)
    with app.app_context():
        with app.open_resource("audit.sql") as schema:
            get_db().executescript(schema.read().decode("utf8"))
    app.cli.add_command(init_db_command)
    app.cli.add_command(seed_command)
