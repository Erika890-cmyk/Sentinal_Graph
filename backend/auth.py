"""
Sign-in for Sentinel Graph: two roles, no passwords in the code.

    admin   can upload files and change incident status
    viewer  can look at everything but cannot change anything

Accounts come from environment variables (put them in a .env file, never in git):
    SENTINEL_ADMIN_USER   (default "admin")    SENTINEL_ADMIN_PASSWORD
    SENTINEL_VIEWER_USER  (default "viewer")   SENTINEL_VIEWER_PASSWORD
    SENTINEL_SECRET       optional: signs the session cookie; a random one is made at start-up if missing
If no password is set at all, sign-in is switched off (handy for local development).

This file knows nothing about FastAPI, so it can be tested on its own.
"""
import base64
import hashlib
import hmac
import os
import time

SESSION_SECONDS = 8 * 3600
COOKIE = "sg_session"


def load_users(env=None) -> dict:
    """{username: {"password": str, "role": "admin"|"viewer"}} from the environment; {} means sign-in is off."""
    env = os.environ if env is None else env
    users = {}
    for role in ("admin", "viewer"):
        pw = env.get(f"SENTINEL_{role.upper()}_PASSWORD", "")
        if pw:
            users[env.get(f"SENTINEL_{role.upper()}_USER", role)] = {"password": pw, "role": role}
    return users


def check_login(username: str, password: str, users: dict):
    """Return the role for a correct username and password, else None. Compares in constant time."""
    user = users.get(username or "")
    stored = user["password"] if user else "x" * 8  # compare anyway so timing does not reveal which names exist
    ok = hmac.compare_digest((password or "").encode(), stored.encode())
    return user["role"] if user and ok else None


def _sign(payload: str, secret: str) -> str:
    return hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()


def make_token(user: str, role: str, secret: str, now: float = None) -> str:
    exp = int((time.time() if now is None else now) + SESSION_SECONDS)
    payload = base64.urlsafe_b64encode(f"{user}|{role}|{exp}".encode()).decode()
    return payload + "." + _sign(payload, secret)


def read_token(token: str, secret: str, now: float = None):
    """Return (user, role) for a valid, unexpired token, else None."""
    try:
        payload, sig = (token or "").rsplit(".", 1)
        if not hmac.compare_digest(sig, _sign(payload, secret)):
            return None
        user, role, exp = base64.urlsafe_b64decode(payload.encode()).decode().rsplit("|", 2)
        if int(exp) < (time.time() if now is None else now) or role not in ("admin", "viewer"):
            return None
        return user, role
    except Exception:
        return None


class LoginLimiter:
    """Stops password guessing: after `max_fails` wrong tries from one address, wait `lock_s` seconds."""

    def __init__(self, max_fails: int = 5, lock_s: int = 60):
        self.max_fails, self.lock_s, self.fails, self.locked_until = max_fails, lock_s, {}, {}

    def blocked(self, who: str, now: float = None) -> bool:
        now = time.time() if now is None else now
        if self.locked_until.get(who, 0) > now:
            return True
        if who in self.locked_until:  # lock has run out: start fresh
            self.locked_until.pop(who), self.fails.pop(who, None)
        return False

    def failed(self, who: str, now: float = None):
        now = time.time() if now is None else now
        self.fails[who] = self.fails.get(who, 0) + 1
        if self.fails[who] >= self.max_fails:
            self.locked_until[who] = now + self.lock_s

    def ok(self, who: str):
        self.fails.pop(who, None)
        self.locked_until.pop(who, None)


# Paths anyone may open before signing in: the dashboard files themselves (no data in them), health and sign-in.
PUBLIC_PREFIXES = ("/dashboard", "/auth/", "/health")


def allowed(path: str, method: str, session) -> tuple:
    """(status_code, message) for a request: 200 fine, 401 not signed in, 403 viewer trying to change something."""
    if path == "/" or path.startswith(PUBLIC_PREFIXES):
        return 200, ""
    if session is None:
        return 401, "Sign in required"
    if session[1] == "viewer" and method not in ("GET", "HEAD", "OPTIONS"):
        return 403, "Viewers can only read. Ask an administrator."
    return 200, ""
