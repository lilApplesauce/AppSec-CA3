import os
import re
import time

import pytest
from werkzeug.security import generate_password_hash

os.environ["SECRET_KEY"] = "test-" + "x" * 40

import app as app_pkg  # noqa: E402
from app import create_app  # noqa: E402
from app import auth as auth_mod  # noqa: E402
from app.db import get_db, init_db  # noqa: E402
from app.seed import seed  # noqa: E402

STRONG = "Tangerine-Volcano-42"


@pytest.fixture
def app(tmp_path):
    a = create_app({"TESTING": True, "DATABASE": str(tmp_path / "t.db")})
    with a.app_context():
        init_db()
        seed()
    return a


@pytest.fixture
def clock(monkeypatch):
    t = [time.time()]
    monkeypatch.setattr(auth_mod, "_now", lambda: t[0])
    return t


TOKEN_RE = re.compile(r'name="csrf_token"\s+value="([^"]+)"')


def tok(c, **kw):
    """SEC-05: fetch a valid CSRF token for this client's session."""
    m = TOKEN_RE.search(c.get("/auth/login", **kw).get_data(as_text=True))
    assert m, "no CSRF token on the login page"
    return m.group(1)


def post(c, url, data, **kw):
    data = dict(data, csrf_token=tok(c, **kw))
    return c.post(url, data=data, **kw)


def strip_token(html):
    """CSRF tokens differ on every page render, so ignore them when comparing pages."""
    return TOKEN_RE.sub('name="csrf_token" value=""', html)


def login(c, u, p, **kw):
    return post(c, "/auth/login" + kw.pop("qs", ""), {"username": u, "password": p}, **kw)


def logged_in(c):
    return c.get("/auth/account").status_code == 200


def user(app, name):
    with app.app_context():
        return get_db().execute("SELECT * FROM users WHERE username=?", (name,)).fetchone()


def copy_client(app, c):
    c2 = app.test_client()
    c2.set_cookie("session", c.get_cookie("session").value)
    return c2


# ---------------- SEC-02 secret key ----------------
def test_refuses_to_start_without_secret(monkeypatch):
    # Stop create_app() from reloading SECRET_KEY out of a developer's .env file,
    # so this test checks the code path, not whatever .env happens to exist.
    monkeypatch.setattr(app_pkg, "load_dotenv", lambda *a, **k: False)
    monkeypatch.delenv("SECRET_KEY")
    with pytest.raises(RuntimeError):
        create_app()
    monkeypatch.setenv("SECRET_KEY", "   ")
    with pytest.raises(RuntimeError):
        create_app()


# ---------------- SEC-01 hashing ----------------
def test_seed_and_register_use_argon2id(app):
    assert user(app, "alice")["password_hash"].startswith("$argon2id$")
    c = app.test_client()
    post(c, "/auth/register", {"username": "zed", "email": "z@t.test", "password": STRONG})
    h = user(app, "zed")["password_hash"]
    assert h.startswith("$argon2id$") and STRONG not in h


def test_legacy_hash_upgraded_on_login(app):
    with app.app_context():
        db = get_db()
        db.execute("UPDATE users SET password_hash=? WHERE username='bob'", (generate_password_hash("Bob123!"),))
        db.commit()
    c = app.test_client()
    assert login(c, "bob", "Bob123!").status_code == 302
    assert user(app, "bob")["password_hash"].startswith("$argon2id$")


def test_legacy_hash_not_upgraded_on_failed_login(app):
    with app.app_context():
        db = get_db()
        db.execute("UPDATE users SET password_hash=? WHERE username='bob'", (generate_password_hash("Bob123!"),))
        db.commit()
    login(app.test_client(), "bob", "wrong")
    assert user(app, "bob")["password_hash"].startswith(("pbkdf2", "scrypt"))


# ---------------- SEC-01 policy ----------------
@pytest.mark.parametrize("pw", ["Short1!", "elevenchars", "password1234", "PASSWORD1234", "Football123456", "123456789012"])
def test_register_rejects_weak(app, pw):
    c = app.test_client()
    post(c, "/auth/register", {"username": "weak_user", "email": "w@t.test", "password": pw})
    assert user(app, "weak_user") is None


def test_common_list_size():
    with open(os.path.join(os.path.dirname(auth_mod.__file__), "common_passwords.txt")) as f:
        assert len([l for l in f if l.strip()]) >= 1000


def test_password_change_policy_and_hash(app):
    c = app.test_client()
    login(c, "alice", "Alice123!")
    post(c, "/auth/account", {"current_password": "Alice123!", "new_password": "short"})
    post(c, "/auth/account", {"current_password": "Alice123!", "new_password": "qwertyuiop123"})
    assert login(app.test_client(), "alice", "Alice123!").status_code == 302
    post(c, "/auth/account", {"current_password": "Alice123!", "new_password": STRONG})
    assert user(app, "alice")["password_hash"].startswith("$argon2id$")
    assert login(app.test_client(), "alice", STRONG).status_code == 302


# ---------------- SEC-01 lockout ----------------
def test_lockout_and_same_message(app, clock):
    c = app.test_client()
    unknown = strip_token(login(c, "nobody", "x").get_data(as_text=True))
    wrong = None
    for _ in range(5):
        wrong = strip_token(login(c, "alice", "bad").get_data(as_text=True))
    assert user(app, "alice")["locked_until"] is not None
    r = login(c, "alice", "Alice123!")
    assert r.status_code == 200
    locked = strip_token(r.get_data(as_text=True))
    msg = auth_mod.LOGIN_FAILED_MESSAGE
    assert msg in unknown and msg in wrong and msg in locked
    assert unknown == wrong == locked
    # survives restart: new app object, same DB
    app2 = create_app({"TESTING": True, "DATABASE": app.config["DATABASE"]})
    assert login(app2.test_client(), "alice", "Alice123!").status_code == 200
    clock[0] += 14 * 60
    assert login(app2.test_client(), "alice", "Alice123!").status_code == 200
    clock[0] += 61
    assert login(app2.test_client(), "alice", "Alice123!").status_code == 302


def test_failures_outside_window_dont_lock(app, clock):
    c = app.test_client()
    for _ in range(4):
        login(c, "alice", "bad")
    clock[0] += 15 * 60 + 1
    login(c, "alice", "bad")
    assert user(app, "alice")["locked_until"] is None


def test_success_resets_counter(app, clock):
    c = app.test_client()
    for _ in range(4):
        login(c, "alice", "bad")
    assert login(c, "alice", "Alice123!").status_code == 302
    for _ in range(4):
        login(app.test_client(), "alice", "bad")
    assert user(app, "alice")["locked_until"] is None
    login(app.test_client(), "alice", "bad")
    assert user(app, "alice")["locked_until"] is not None


# ---------------- SEC-01 lockout on /auth/account (bypass regression) ----------------
def failed_count(app, name):
    with app.app_context():
        return get_db().execute(
            "SELECT COUNT(*) FROM failed_logins f JOIN users u ON u.id = f.user_id WHERE u.username=?",
            (name,)).fetchone()[0]


def lockout_events(app, name):
    with app.app_context():
        return get_db().execute(
            "SELECT COUNT(*) FROM audit_log a JOIN users u ON u.id = a.target "
            "WHERE a.action='account_lockout' AND u.username=?", (name,)).fetchone()[0]


def change_pw(c, current, new=STRONG):
    return post(c, "/auth/account", {"current_password": current, "new_password": new})


def test_account_wrong_current_password_locks_and_logs_out(app, clock):
    c = app.test_client()
    login(c, "alice", "Alice123!")
    stolen = copy_client(app, c)
    old_hash = user(app, "alice")["password_hash"]
    for i in range(4):
        r = change_pw(c, "bad")
        assert r.status_code == 200
        assert logged_in(c) and user(app, "alice")["locked_until"] is None
        assert failed_count(app, "alice") == i + 1
    r = change_pw(c, "bad")  # 5th failure
    assert r.status_code == 302 and r.headers["Location"] == "/auth/login"
    assert user(app, "alice")["locked_until"] is not None
    assert lockout_events(app, "alice") == 1
    assert auth_mod.LOGIN_FAILED_MESSAGE in c.get("/auth/login").get_data(as_text=True)
    assert not logged_in(c)
    assert not logged_in(stolen)  # session_version bumped: copied cookies die too
    assert user(app, "alice")["password_hash"] == old_hash
    # The real password does not work at the login form until the lock expires.
    assert login(app.test_client(), "alice", "Alice123!").status_code == 200
    clock[0] += 15 * 60 + 1
    assert login(app.test_client(), "alice", "Alice123!").status_code == 302


def test_account_and_login_failures_share_one_counter(app, clock):
    c = app.test_client()
    login(c, "alice", "Alice123!")
    for _ in range(3):
        login(app.test_client(), "alice", "bad")
    change_pw(c, "bad")
    assert logged_in(c) and user(app, "alice")["locked_until"] is None
    assert change_pw(c, "bad").status_code == 302
    assert user(app, "alice")["locked_until"] is not None
    assert not logged_in(c)


def test_locked_account_cannot_change_password(app, clock, monkeypatch):
    c = app.test_client()
    login(c, "alice", "Alice123!")
    stolen = copy_client(app, c)
    for _ in range(5):  # lock via the login form from elsewhere
        login(app.test_client(), "alice", "bad")
    assert user(app, "alice")["locked_until"] is not None
    old_hash = user(app, "alice")["password_hash"]

    def must_not_be_called(*a, **k):
        raise AssertionError("password checked while account locked")
    monkeypatch.setattr(auth_mod, "verify_password", must_not_be_called)

    r = change_pw(stolen, "Alice123!")  # correct current password
    assert r.status_code == 302 and r.headers["Location"] == "/auth/login"
    assert user(app, "alice")["password_hash"] == old_hash
    assert failed_count(app, "alice") == 0  # a locked attempt is not counted
    assert not logged_in(stolen) and not logged_in(c)


def test_account_success_resets_counter(app, clock):
    c = app.test_client()
    login(c, "alice", "Alice123!")
    for _ in range(4):
        change_pw(c, "bad")
    assert failed_count(app, "alice") == 4
    r = change_pw(c, "Alice123!")
    assert r.status_code == 302 and r.headers["Location"] == "/auth/account"
    assert failed_count(app, "alice") == 0 and logged_in(c)
    for _ in range(4):
        change_pw(c, "bad", "Another-Strong-Pass-77")
    assert user(app, "alice")["locked_until"] is None and logged_in(c)


def test_account_csrf_still_enforced(app):
    app.config["WTF_CSRF_ENABLED"] = True
    c = app.test_client()
    login(c, "alice", "Alice123!")
    r = c.post("/auth/account", data={"current_password": "bad", "new_password": STRONG})
    assert r.status_code == 400
    assert failed_count(app, "alice") == 0


def test_disabled_same_message(app):
    with app.app_context():
        get_db().execute("UPDATE users SET is_active=0 WHERE username='bob'")
        get_db().commit()
    r = login(app.test_client(), "bob", "Bob123!")
    assert r.status_code == 200 and auth_mod.LOGIN_FAILED_MESSAGE in r.get_data(as_text=True)


# ---------------- SEC-01 IP rate limit ----------------
def test_ip_rate_limit(app, clock):
    c = app.test_client()
    for i in range(20):
        assert login(c, f"nobody{i}", "x").status_code == 200
    assert login(c, "alice", "Alice123!").status_code == 429
    other = app.test_client()
    assert login(other, "alice", "Alice123!", environ_base={"REMOTE_ADDR": "10.0.0.9"}).status_code == 302
    clock[0] += 15 * 60 + 1
    assert login(c, "alice", "Alice123!").status_code == 302


# ---------------- SEC-02 cookies ----------------
def test_cookie_flags(app, monkeypatch):
    r = login(app.test_client(), "alice", "Alice123!")
    sc = r.headers["Set-Cookie"]
    assert "HttpOnly" in sc and "SameSite=Lax" in sc and "Secure" not in sc
    monkeypatch.setenv("SESSION_COOKIE_SECURE", "true")
    app2 = create_app({"TESTING": True, "DATABASE": app.config["DATABASE"]})
    assert "Secure" in login(app2.test_client(), "alice", "Alice123!").headers["Set-Cookie"]


# ---------------- SEC-02 timeouts ----------------
def test_idle_timeout(app, clock):
    c = app.test_client()
    login(c, "alice", "Alice123!")
    clock[0] += 14 * 60
    assert logged_in(c)
    clock[0] += 15 * 60 + 1
    assert not logged_in(c)


def test_absolute_timeout(app, clock):
    c = app.test_client()
    login(c, "alice", "Alice123!")
    for _ in range(47):  # 7h50m of activity every 10 min
        clock[0] += 600
        assert logged_in(c)
    clock[0] += 600 + 1  # 8h00m01s
    assert not logged_in(c)


def test_old_idle_cookie_replay_rejected(app, clock):
    c = app.test_client()
    login(c, "alice", "Alice123!")
    old = copy_client(app, c)
    for _ in range(3):
        clock[0] += 600
        assert logged_in(c)
    clock[0] += 600  # old cookie last_seen is now 40 min ago
    assert not logged_in(old)


# ---------------- SEC-02 revocation ----------------
def test_logout_invalidates_copied_cookie(app):
    c = app.test_client()
    login(c, "alice", "Alice123!")
    stolen = copy_client(app, c)
    assert logged_in(stolen)
    post(c, "/auth/logout", {})
    assert not logged_in(stolen)


def test_password_change_invalidates_old_cookie(app):
    c = app.test_client()
    login(c, "alice", "Alice123!")
    stolen = copy_client(app, c)
    other = app.test_client()
    login(other, "alice", "Alice123!")
    post(c, "/auth/account", {"current_password": "Alice123!", "new_password": STRONG})
    assert not logged_in(stolen)
    assert not logged_in(other)
    assert logged_in(c)


def test_admin_disable_kills_session(app):
    a = app.test_client()
    login(a, "admin", "Admin123!")
    c = app.test_client()
    login(c, "alice", "Alice123!")
    assert logged_in(c)
    alice_id = user(app, "alice")["id"]
    post(a, f"/admin/users/{alice_id}/toggle", {})
    assert not logged_in(c)
    post(a, f"/admin/users/{alice_id}/toggle", {})  # re-enable: old cookie still dead
    assert not logged_in(c)
    assert login(app.test_client(), "alice", "Alice123!").status_code == 302


def test_disabled_session_rejected_even_without_version_bump(app):
    c = app.test_client()
    login(c, "alice", "Alice123!")
    with app.app_context():
        get_db().execute("UPDATE users SET is_active=0 WHERE username='alice'")
        get_db().commit()
    assert not logged_in(c)


# ---------------- SEC-02 next ----------------
@pytest.mark.parametrize("nxt,expected", [
    ("/orders/", "/orders/"),
    ("/cart/?a=1", "/cart/?a=1"),
    ("https://evil.test/", "/"),
    ("//evil.test/", "/"),
    ("/\\evil.test", "/"),
    ("\\\\evil.test", "/"),
    ("/%09/evil.test", "/%09/evil.test"),
    ("javascript:alert(1)", "/"),
    ("evil.test", "/"),
    ("http:/evil.test", "/"),
])
def test_next_param(app, nxt, expected):
    from urllib.parse import quote
    r = login(app.test_client(), "alice", "Alice123!", qs="?next=" + quote(nxt, safe=""))
    assert r.status_code == 302
    assert r.headers["Location"] == expected


def test_next_with_tab_rejected(app):
    assert not auth_mod.is_safe_next("/\t/evil.test")
    assert not auth_mod.is_safe_next("/\n/evil.test")


# ---------------- regression: features still work ----------------
def test_basic_features(app):
    c = app.test_client()
    assert c.get("/").status_code == 200
    login(c, "alice", "Alice123!")
    assert c.get("/orders/").status_code in (200, 308)
    s = app.test_client()
    login(s, "staff1", "Staff123!")
    assert s.get("/staff/products").status_code in (200, 308)
