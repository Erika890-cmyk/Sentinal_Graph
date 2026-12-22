"""Tests for backend/auth.py (sign-in, session tokens, roles)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))
import auth  # noqa: E402

ENV = {"SENTINEL_ADMIN_PASSWORD": "a-pass", "SENTINEL_VIEWER_PASSWORD": "v-pass", "SENTINEL_VIEWER_USER": "guest"}


def test_no_passwords_means_sign_in_is_off():
    assert auth.load_users({}) == {}
    assert set(auth.load_users(ENV)) == {"admin", "guest"}


def test_login_checks_user_password_and_gives_role():
    u = auth.load_users(ENV)
    assert auth.check_login("admin", "a-pass", u) == "admin"
    assert auth.check_login("guest", "v-pass", u) == "viewer"
    assert auth.check_login("admin", "wrong", u) is None
    assert auth.check_login("nobody", "a-pass", u) is None
    assert auth.check_login("admin", "", u) is None and auth.check_login(None, None, u) is None


def test_token_round_trip_expiry_and_tampering():
    t = auth.make_token("admin", "admin", "secret", now=1000)
    assert auth.read_token(t, "secret", now=1001) == ("admin", "admin")
    assert auth.read_token(t, "other-secret", now=1001) is None            # wrong key
    assert auth.read_token(t, "secret", now=1000 + auth.SESSION_SECONDS + 1) is None   # expired
    body, sig = t.rsplit(".", 1)
    assert auth.read_token(body + "." + "0" * len(sig), "secret", now=1001) is None    # bad signature
    assert auth.read_token("garbage", "secret") is None and auth.read_token(None, "secret") is None


def test_token_cannot_be_upgraded_from_viewer_to_admin():
    t = auth.make_token("guest", "viewer", "secret", now=1000)
    import base64
    body, sig = t.rsplit(".", 1)
    fake = base64.urlsafe_b64encode(base64.urlsafe_b64decode(body).replace(b"viewer", b"admin")).decode() + "." + sig
    assert auth.read_token(fake, "secret", now=1001) is None


def test_limiter_locks_after_five_failures_and_recovers():
    lim = auth.LoginLimiter(5, 60)
    for _ in range(4):
        lim.failed("1.2.3.4", now=0)
    assert not lim.blocked("1.2.3.4", now=1)
    lim.failed("1.2.3.4", now=1)
    assert lim.blocked("1.2.3.4", now=2) and not lim.blocked("9.9.9.9", now=2)
    assert not lim.blocked("1.2.3.4", now=62)
    lim.failed("1.2.3.4", now=63); lim.ok("1.2.3.4")
    assert lim.fails == {}


def test_access_rules():
    assert auth.allowed("/dashboard/", "GET", None)[0] == 200 and auth.allowed("/auth/login", "POST", None)[0] == 200
    assert auth.allowed("/incidents", "GET", None)[0] == 401
    assert auth.allowed("/incidents", "GET", ("g", "viewer"))[0] == 200
    assert auth.allowed("/upload", "POST", ("g", "viewer"))[0] == 403
    assert auth.allowed("/upload", "POST", ("a", "admin"))[0] == 200
