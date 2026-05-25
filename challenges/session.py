import base64
import json
import jwt as pyjwt
from config import FLAGS, JWT_WEAK_SECRET


def decode_session1_cookie(raw: str):
    """Decode the base64 JSON cookie for challenge 1."""
    try:
        data = json.loads(base64.b64decode(raw.encode()).decode())
        return data
    except Exception:
        return None


def make_session1_cookie(user: str = "guest", role: str = "user") -> str:
    payload = {"user": user, "role": role}
    return base64.b64encode(json.dumps(payload).encode()).decode()


def check_session1(cookie_value: str):
    """Return (flag, error) based on decoded cookie."""
    data = decode_session1_cookie(cookie_value)
    if data is None:
        return None, "Invalid cookie encoding"
    if data.get("role") == "admin":
        return FLAGS["session1"], None
    return None, f"Access denied. Role '{data.get('role')}' is not admin."


# ── Session 2 – JWT ───────────────────────────────────────────────────────────

def make_session2_token(user: str = "guest", role: str = "user") -> str:
    payload = {"user": user, "role": role}
    return pyjwt.encode(payload, JWT_WEAK_SECRET, algorithm="HS256")


def check_session2(token: str):
    """Verify a JWT submitted by the user. Return (flag, error)."""
    try:
        payload = pyjwt.decode(token, JWT_WEAK_SECRET, algorithms=["HS256"])
        if payload.get("role") == "admin":
            return FLAGS["session2"], None
        return None, f"Token valid but role is '{payload.get('role')}', not 'admin'."
    except pyjwt.ExpiredSignatureError:
        return None, "Token has expired."
    except pyjwt.InvalidTokenError as exc:
        return None, f"Invalid token: {exc}"
