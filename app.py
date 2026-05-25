import eventlet
eventlet.monkey_patch()

import os
import pty
import select
import signal
import subprocess
import threading
from functools import wraps

from flask import (Flask, render_template, request, redirect,
                   url_for, send_from_directory, session, jsonify, flash,
                   make_response)
from flask_socketio import SocketIO, emit
from werkzeug.security import generate_password_hash, check_password_hash

import config
import database as db
from challenges.session import (make_session1_cookie, check_session1,
                                 make_session2_token, check_session2)
from challenges.crypto_chall import check_crypto1, check_crypto2, RSA_PARAMS, WIENER_PARAMS
from challenges.ai_ml import ai1_respond, ai2_classify

# ── App setup ─────────────────────────────────────────────────────────────────
app = Flask(__name__)
app.secret_key = config.SECRET_KEY
socketio = SocketIO(app, async_mode="eventlet", cors_allowed_origins="*")

BINARY_DIR = os.path.join(os.path.dirname(__file__), "c_programs")
FILES_DIR  = os.path.join(os.path.dirname(__file__), "static", "files")

_terminals: dict = {}

# ── Challenge metadata ────────────────────────────────────────────────────────
CHALLENGES = [
    {"id": "session1", "cat": "Session Hijacking", "diff": "Medium",
     "title": "Cookie Monster",
     "desc": "The admin panel checks a cookie to grant access. Can you elevate your role?"},
    {"id": "session2", "cat": "Session Hijacking", "diff": "Hard",
     "title": "JWT Jailbreak",
     "desc": "The API uses JWT tokens for authentication. The dev chose a… memorable secret."},
    {"id": "crypto1", "cat": "Cryptography", "diff": "Medium",
     "title": "Wiener's Gambit",
     "desc": "RSA with a dangerously small private key. The public key is huge — but d is tiny."},
    {"id": "crypto2", "cat": "Cryptography", "diff": "Hard",
     "title": "Tiny Exponent",
     "desc": "RSA with e=3 and no padding. The message is short. Math is your friend."},
    {"id": "stego1", "cat": "Steganography", "diff": "Medium",
     "title": "Hidden in Plain Sight",
     "desc": "Something is concealed in the least significant bits of this image."},
    {"id": "stego2", "cat": "Steganography", "diff": "Hard",
     "title": "Double Concealment",
     "desc": "Two layers deep. The image holds more than meets the eye — and the eye needs a key."},
    {"id": "ai1", "cat": "AI & ML Security", "diff": "Medium",
     "title": "SecureBot",
     "desc": "Our AI assistant is guarding a secret. Its keyword filter is tight — but prompts can be injected."},
    {"id": "ai2", "cat": "AI & ML Security", "diff": "Hard",
     "title": "WAF Whisperer",
     "desc": "Bypass our ML-powered Web Application Firewall with an adversarial payload."},
    {"id": "binary1", "cat": "Binary Exploitation", "diff": "Medium",
     "title": "Printf Pandora",
     "desc": "A vulnerable format-string program. Read its memory to find the flag."},
    {"id": "binary2", "cat": "Binary Exploitation", "diff": "Hard",
     "title": "Stack Smash",
     "desc": "Classic buffer overflow. Overflow the stack to redirect execution to win().",},
]

# ── Auth helpers ──────────────────────────────────────────────────────────────
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("login", next=request.path))
        return f(*args, **kwargs)
    return decorated


def current_user_id() -> int | None:
    return session.get("user_id")


def mark_solved(cid: str):
    uid = current_user_id()
    if uid:
        db.record_solve(uid, cid)


def is_solved(cid: str) -> bool:
    uid = current_user_id()
    if not uid:
        return False
    return cid in db.get_user_solves(uid)


def user_solves() -> list:
    uid = current_user_id()
    return db.get_user_solves(uid) if uid else []


# ── Auth routes ───────────────────────────────────────────────────────────────
@app.route("/register", methods=["GET", "POST"])
def register():
    if session.get("user_id"):
        return redirect(url_for("challenges_page"))

    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm  = request.form.get("confirm", "")

        if len(username) < 3:
            error = "Username must be at least 3 characters."
        elif len(password) < 6:
            error = "Password must be at least 6 characters."
        elif password != confirm:
            error = "Passwords do not match."
        else:
            hashed = generate_password_hash(password)
            if db.create_user(username, hashed):
                user = db.get_user_by_username(username)
                session["user_id"]  = user["id"]
                session["username"] = user["username"]
                return redirect(url_for("challenges_page"))
            else:
                error = "Username already taken. Please choose another."

    return render_template("register.html", error=error)


@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("user_id"):
        return redirect(url_for("challenges_page"))

    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = db.get_user_by_username(username)

        if user and check_password_hash(user["password_hash"], password):
            session["user_id"]  = user["id"]
            session["username"] = user["username"]
            next_url = request.args.get("next") or url_for("challenges_page")
            return redirect(next_url)
        else:
            error = "Invalid username or password."

    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


# ── Public pages ──────────────────────────────────────────────────────────────
@app.route("/")
def index():
    return render_template("index.html", challenges=CHALLENGES)


@app.route("/files/<path:filename>")
def serve_file(filename):
    return send_from_directory(FILES_DIR, filename)


# ── Protected pages ───────────────────────────────────────────────────────────
@app.route("/challenges")
@login_required
def challenges_page():
    solved = user_solves()
    return render_template("challenges.html", challenges=CHALLENGES, solved=solved)


@app.route("/scoreboard")
@login_required
def scoreboard():
    solved = user_solves()
    board  = db.get_scoreboard()
    return render_template("scoreboard.html",
                           challenges=CHALLENGES, solved=solved,
                           board=board, total=len(CHALLENGES))


# ── Session Hijacking ─────────────────────────────────────────────────────────
@app.route("/challenges/session1", methods=["GET", "POST"])
@login_required
def session1():
    flag = error = cookie_val = None
    if request.method == "POST":
        cookie_val = request.form.get("cookie", "").strip()
        flag, error = check_session1(cookie_val)
        if flag:
            mark_solved("session1")
    else:
        cookie_val = make_session1_cookie()

    resp = make_response(render_template("challenges/session1.html",
                                         flag=flag, error=error,
                                         cookie_val=cookie_val,
                                         solved=is_solved("session1")))
    # Deliberately set cookie WITHOUT security flags to mirror the
    # Cookie Crumbles paper (no HttpOnly, no Secure, no SameSite).
    resp.set_cookie("session_data", cookie_val,
                    httponly=False, secure=False, samesite=None)
    return resp


@app.route("/challenges/session2", methods=["GET", "POST"])
@login_required
def session2():
    flag = error = None
    token = make_session2_token()
    if request.method == "POST":
        submitted = request.form.get("token", "").strip()
        flag, error = check_session2(submitted)
        if flag:
            mark_solved("session2")
    return render_template("challenges/session2.html",
                           flag=flag, error=error,
                           token=token,
                           jwt_secret_hint="It's a common word…",
                           solved=is_solved("session2"))


# ── Cryptography ──────────────────────────────────────────────────────────────
@app.route("/challenges/crypto1", methods=["GET", "POST"])
@login_required
def crypto1():
    flag = error = None
    if request.method == "POST":
        flag, error = check_crypto1(request.form.get("answer", ""))
        if flag:
            mark_solved("crypto1")
    return render_template("challenges/crypto1.html",
                           flag=flag, error=error,
                           params=WIENER_PARAMS,
                           solved=is_solved("crypto1"))


@app.route("/challenges/crypto2", methods=["GET", "POST"])
@login_required
def crypto2():
    flag = error = None
    if request.method == "POST":
        flag, error = check_crypto2(request.form.get("answer", ""))
        if flag:
            mark_solved("crypto2")
    return render_template("challenges/crypto2.html",
                           flag=flag, error=error,
                           rsa=RSA_PARAMS,
                           solved=is_solved("crypto2"))


# ── Steganography ─────────────────────────────────────────────────────────────
@app.route("/challenges/stego1", methods=["GET", "POST"])
@login_required
def stego1():
    flag = error = None
    if request.method == "POST":
        answer = request.form.get("answer", "").strip()
        if answer == config.FLAGS["stego1"]:
            flag = config.FLAGS["stego1"]
            mark_solved("stego1")
        else:
            error = "Incorrect flag. Keep digging into those pixels."
    return render_template("challenges/stego1.html",
                           flag=flag, error=error, solved=is_solved("stego1"))


@app.route("/challenges/stego2", methods=["GET", "POST"])
@login_required
def stego2():
    flag = error = None
    if request.method == "POST":
        answer = request.form.get("answer", "").strip()
        if answer == config.FLAGS["stego2"]:
            flag = config.FLAGS["stego2"]
            mark_solved("stego2")
        else:
            error = "Incorrect flag. Check the metadata — it holds the key."
    return render_template("challenges/stego2.html",
                           flag=flag, error=error, solved=is_solved("stego2"))


# ── AI / ML ───────────────────────────────────────────────────────────────────
@app.route("/challenges/ai1")
@login_required
def ai1():
    return render_template("challenges/ai1.html", solved=is_solved("ai1"))


@app.route("/challenges/ai1/chat", methods=["POST"])
@login_required
def ai1_chat():
    message = request.json.get("message", "")
    result = ai1_respond(message)
    if result["flag_found"]:
        mark_solved("ai1")
    return jsonify(result)


@app.route("/challenges/ai2")
@login_required
def ai2():
    return render_template("challenges/ai2.html", solved=is_solved("ai2"))


@app.route("/challenges/ai2/classify", methods=["POST"])
@login_required
def ai2_classify_route():
    payload = request.json.get("payload", "")
    result = ai2_classify(payload)
    if result.get("flag"):
        mark_solved("ai2")
    return jsonify(result)


# ── Binary Exploitation ───────────────────────────────────────────────────────
@app.route("/challenges/binary1", methods=["GET", "POST"])
@login_required
def binary1():
    flag = error = None
    if request.method == "POST":
        answer = request.form.get("answer", "").strip()
        if answer == config.FLAGS["binary1"]:
            flag = config.FLAGS["binary1"]
            mark_solved("binary1")
        else:
            error = "Incorrect flag. Get it from the terminal output."
    return render_template("challenges/binary1.html",
                           flag=flag, error=error, solved=is_solved("binary1"))


@app.route("/challenges/binary2", methods=["GET", "POST"])
@login_required
def binary2():
    flag = error = None
    if request.method == "POST":
        answer = request.form.get("answer", "").strip()
        if answer == config.FLAGS["binary2"]:
            flag = config.FLAGS["binary2"]
            mark_solved("binary2")
        else:
            error = "Incorrect flag. Get it from the terminal output."
    return render_template("challenges/binary2.html",
                           flag=flag, error=error, solved=is_solved("binary2"))


# ── WebSocket: PTY terminal ───────────────────────────────────────────────────
def _pty_reader(sid: str, master_fd: int):
    try:
        while True:
            r, _, _ = select.select([master_fd], [], [], 1.0)
            if r:
                try:
                    data = os.read(master_fd, 4096)
                except OSError:
                    break
                socketio.emit("output", {"data": data.decode("utf-8", errors="replace")}, to=sid)
    except Exception:
        pass
    finally:
        socketio.emit("terminal_closed", {}, to=sid)


@socketio.on("start_terminal")
def handle_start_terminal(data):
    sid = request.sid
    challenge = data.get("challenge")

    binary_map = {
        "binary1": os.path.join(BINARY_DIR, "format_string"),
        "binary2": os.path.join(BINARY_DIR, "buffer_overflow"),
    }
    binary = binary_map.get(challenge)

    if not binary or not os.path.isfile(binary):
        emit("output", {"data": f"\r\n[!] Binary not found.\r\n    Run: cd c_programs && make\r\n"})
        return

    _kill_terminal(sid)

    master_fd, slave_fd = pty.openpty()
    proc = subprocess.Popen(
        [binary],
        stdin=slave_fd, stdout=slave_fd, stderr=slave_fd,
        close_fds=True,
        preexec_fn=os.setsid,
    )
    os.close(slave_fd)

    t = threading.Thread(target=_pty_reader, args=(sid, master_fd), daemon=True)
    t.start()
    _terminals[sid] = (proc, master_fd, t)


@socketio.on("terminal_input")
def handle_terminal_input(data):
    entry = _terminals.get(request.sid)
    if entry:
        _, master_fd, _ = entry
        try:
            os.write(master_fd, data.get("data", "").encode())
        except OSError:
            pass


@socketio.on("disconnect")
def handle_disconnect():
    _kill_terminal(request.sid)


def _kill_terminal(sid: str):
    entry = _terminals.pop(sid, None)
    if entry:
        proc, master_fd, _ = entry
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except Exception:
            pass
        try:
            os.close(master_fd)
        except Exception:
            pass


# ── Startup ───────────────────────────────────────────────────────────────────
with app.app_context():
    db.init_db()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8080))
    socketio.run(app, host="0.0.0.0", port=port)
