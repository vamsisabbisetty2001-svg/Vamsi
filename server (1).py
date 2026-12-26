"""Training app server: Gmail accounts, forgot-password OTP, Live Chat, and login alerts.

Run:   GEMINI_API_KEY=your_key NOTIFY_TO=you@gmail.com SMTP_USER=sender@gmail.com SMTP_PASS=app_password python3 server.py
Mail:  SMTP settings are needed to send OTP emails to users and login alerts to the owner.
       Without them, OTP emails cannot be sent and the alert is written to login_events.log only.
Open:  http://localhost:8000
Passwords are stored only as salted hashes in users.json, which is never served to browsers.
"""
import json, os, re, time, hashlib, hmac, secrets, smtplib, threading, datetime
import http.server, socketserver, urllib.request, urllib.error
from email.message import EmailMessage

ROOT = os.path.dirname(os.path.abspath(__file__))
USERS_FILE = os.path.join(ROOT, "users.json")
LOG_FILE = os.path.join(ROOT, "login_events.log")
KEY = os.environ.get("GEMINI_API_KEY", "").strip()
MODEL = os.environ.get("GEMINI_MODEL", "gemini-3.5-flash-lite")
PORT = int(os.environ.get("PORT", "8000"))
NOTIFY_TO = os.environ.get("NOTIFY_TO", "").strip()
SMTP_HOST = os.environ.get("SMTP_HOST", "smtp.gmail.com").strip()
SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
SMTP_USER = os.environ.get("SMTP_USER", "").strip()
SMTP_PASS = os.environ.get("SMTP_PASS", "")
SYSTEM = (
    "You are a patient, clear tutor in the Vamsi AI Technologies training app. "
    "The learner is a beginner (a civil engineering graduate working in IT) who wants to become a GenAI Engineer. "
    "Answer any question the learner asks, about their training, Python, Git, SQL, AI, GenAI or anything else. "
    "Use plain language, short steps and small code examples when they help. Do not use analogies unless the learner asks for one. "
    "If a question is unclear, ask one short follow-up question."
)
GMAIL_RE = re.compile(r"^[a-z0-9._%+-]+@(gmail\.com|googlemail\.com)$")
OTP_TTL = 600        # seconds an OTP stays valid
OTP_RESEND = 60      # seconds before a new OTP can be requested
OTP_MAX_TRIES = 5
LOCK = threading.Lock()
SESSIONS = {}        # token -> email (in memory; restarting the server signs everyone out)
OTPS = {}            # email -> {"hash": str, "salt": str, "expires": float, "sent": float, "tries": int}


def load_users():
    try:
        with open(USERS_FILE, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def save_users(users):
    tmp = USERS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(users, f, indent=2)
    os.replace(tmp, USERS_FILE)


def hash_pw(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 200000).hex()
    return salt, digest


def public(u):
    return {"email": u["email"], "first": u["first"], "last": u["last"], "nick": u["nick"],
            "created": u["created"], "last_login": u.get("last_login"), "logins": u.get("logins", 0)}


def smtp_ready():
    return bool(SMTP_HOST and SMTP_USER and SMTP_PASS)


def send_email(to, subject, body):
    """Send one email. Returns True if it was sent."""
    if not (smtp_ready() and to):
        return False
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = SMTP_USER
    msg["To"] = to
    msg.set_content(body)
    try:
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=30) as s:
            s.starttls()
            s.login(SMTP_USER, SMTP_PASS)
            s.send_message(msg)
        return True
    except Exception:
        return False


def notify_owner(subject, body):
    """Write the event to the log, then email the owner in the background."""
    stamp = datetime.datetime.now().isoformat(timespec="seconds")
    with LOCK:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(f"{stamp} | {subject} | {body}\n")
    threading.Thread(target=send_email, args=(NOTIFY_TO, subject, body), daemon=True).start()


class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=ROOT, **kwargs)

    def reply(self, code, obj):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        try:
            return json.loads(self.rfile.read(length) or b"{}")
        except Exception:
            return None

    def current_user(self):
        auth = self.headers.get("Authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else ""
        email = SESSIONS.get(token)
        if not email:
            return None, None
        return token, load_users().get(email)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/":
            path = "/index.html"
        if path == "/api/me":
            _, u = self.current_user()
            if not u:
                return self.reply(401, {"error": "Please log in."})
            return self.reply(200, {"user": public(u)})
        if path != "/index.html":
            # Only the app page is served. Accounts, logs and server code stay private.
            return self.reply(404, {"error": "Not found"})
        return super().do_GET()

    def do_POST(self):
        path = self.path.split("?")[0]
        body = self.read_json()
        if body is None:
            return self.reply(400, {"error": "The request could not be read."})

        if path == "/api/signup":
            email = str(body.get("email", "")).strip().lower()
            pw = str(body.get("password", ""))
            first = str(body.get("first", "")).strip()
            last = str(body.get("last", "")).strip()
            nick = str(body.get("nick", "")).strip()
            if not GMAIL_RE.match(email):
                return self.reply(400, {"error": "Use a Gmail address, for example name@gmail.com."})
            if len(pw) < 8:
                return self.reply(400, {"error": "Password must be at least 8 characters."})
            if not first or not last or not nick:
                return self.reply(400, {"error": "First name, last name and nickname are all required."})
            with LOCK:
                users = load_users()
                if email in users:
                    return self.reply(409, {"error": "Account already exists with this Gmail. Please log in instead."})
                salt, digest = hash_pw(pw)
                users[email] = {"email": email, "first": first, "last": last, "nick": nick,
                                "salt": salt, "hash": digest,
                                "created": datetime.date.today().isoformat(), "last_login": None, "logins": 0}
                save_users(users)
            notify_owner("New account created", f"{first} {last} ({nick}) created an account with {email}.")
            token = secrets.token_urlsafe(32)
            SESSIONS[token] = email
            return self.reply(200, {"token": token, "user": public(users[email])})

        if path == "/api/login":
            email = str(body.get("email", "")).strip().lower()
            pw = str(body.get("password", ""))
            with LOCK:
                users = load_users()
                u = users.get(email)
                if not u:
                    return self.reply(401, {"error": "No account with this Gmail. Create an account first."})
                _, digest = hash_pw(pw, u["salt"])
                if not hmac.compare_digest(digest, u["hash"]):
                    return self.reply(401, {"error": "Wrong password. Try again."})
                u["logins"] = u.get("logins", 0) + 1
                u["last_login"] = datetime.datetime.now().isoformat(timespec="seconds")
                save_users(users)
            notify_owner("Login: " + email,
                         f"{u['first']} {u['last']} ({u['nick']}) logged in with {email} at {u['last_login']}. Login number {u['logins']}.")
            token = secrets.token_urlsafe(32)
            SESSIONS[token] = email
            return self.reply(200, {"token": token, "user": public(u)})

        if path == "/api/forgot":
            email = str(body.get("email", "")).strip().lower()
            if not GMAIL_RE.match(email):
                return self.reply(400, {"error": "Use the Gmail address you signed up with."})
            with LOCK:
                if email not in load_users():
                    return self.reply(404, {"error": "No account with this Gmail. Create an account first."})
                now = time.time()
                old = OTPS.get(email)
                if old and now - old["sent"] < OTP_RESEND:
                    wait = int(OTP_RESEND - (now - old["sent"]))
                    return self.reply(429, {"error": f"Please wait {wait} seconds before asking for a new code."})
                if not smtp_ready():
                    return self.reply(503, {"error": "Email is not set up on the server yet, so the code cannot be sent. Ask the site owner."})
                code = f"{secrets.randbelow(1000000):06d}"
                salt, digest = hash_pw(code)
                OTPS[email] = {"hash": digest, "salt": salt, "expires": now + OTP_TTL, "sent": now, "tries": 0}
            sent = send_email(email, "Your password reset code",
                              f"Your password reset code is {code}. It expires in 10 minutes. If you did not ask for this, ignore this email.")
            if not sent:
                OTPS.pop(email, None)
                return self.reply(502, {"error": "The code could not be emailed. Try again in a little while."})
            return self.reply(200, {"ok": True, "message": "A 6-digit code was sent to " + email + "."})

        if path == "/api/reset":
            email = str(body.get("email", "")).strip().lower()
            code = str(body.get("code", "")).strip()
            pw = str(body.get("password", ""))
            if len(pw) < 8:
                return self.reply(400, {"error": "Password must be at least 8 characters."})
            with LOCK:
                users = load_users()
                u = users.get(email)
                otp = OTPS.get(email)
                if not u or not otp:
                    return self.reply(400, {"error": "Ask for a new code first."})
                if time.time() > otp["expires"]:
                    OTPS.pop(email, None)
                    return self.reply(400, {"error": "This code has expired. Ask for a new code."})
                if otp["tries"] >= OTP_MAX_TRIES:
                    OTPS.pop(email, None)
                    return self.reply(400, {"error": "Too many wrong codes. Ask for a new code."})
                _, digest = hash_pw(code, otp["salt"])
                if not hmac.compare_digest(digest, otp["hash"]):
                    otp["tries"] += 1
                    return self.reply(400, {"error": "The code is wrong. Check the email and try again."})
                salt, digest = hash_pw(pw)
                u["salt"], u["hash"] = salt, digest
                save_users(users)
                OTPS.pop(email, None)
                for tok in [t for t, e in SESSIONS.items() if e == email]:
                    SESSIONS.pop(tok, None)
            return self.reply(200, {"ok": True})

        if path == "/api/logout":
            token, _ = self.current_user()
            if token:
                SESSIONS.pop(token, None)
            return self.reply(200, {"ok": True})

        if path == "/api/chat":
            _, u = self.current_user()
            if not u:
                return self.reply(401, {"error": "Please log in to use Live Chat."})
            if not KEY:
                return self.reply(503, {"error": "No API key is set on the server. Set GEMINI_API_KEY and restart server.py."})
            msgs = [m for m in body.get("messages", [])
                    if isinstance(m, dict) and m.get("role") in ("user", "assistant") and isinstance(m.get("content"), str)][-12:]
            if not msgs:
                return self.reply(400, {"error": "Type a question first."})
            contents = [{"role": "model" if m["role"] == "assistant" else "user",
                         "parts": [{"text": m["content"][:4000]}]} for m in msgs]
            payload = {"systemInstruction": {"parts": [{"text": SYSTEM}]},
                       "contents": contents}
            url = "https://generativelanguage.googleapis.com/v1beta/models/" + MODEL + ":generateContent"
            req = urllib.request.Request(
                url,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json", "x-goog-api-key": KEY})
            try:
                with urllib.request.urlopen(req, timeout=90) as r:
                    data = json.loads(r.read())
                parts = data["candidates"][0]["content"]["parts"]
                text = "".join(p.get("text", "") for p in parts).strip()
                if not text:
                    return self.reply(502, {"error": "The AI service sent an empty answer. Try rephrasing."})
                return self.reply(200, {"reply": text})
            except urllib.error.HTTPError as e:
                return self.reply(502, {"error": "The AI service returned an error (" + str(e.code) + "). Check the Gemini key and the model name."})
            except Exception:
                return self.reply(502, {"error": "Could not reach the AI service. Check the internet connection."})

        return self.reply(404, {"error": "Not found"})

    def log_message(self, fmt, *args):
        pass


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    print("Serving on port", PORT, "| AI key set:", bool(KEY), "| email set:", smtp_ready(), "| owner alerts to:", NOTIFY_TO or "(not set)")
    Server(("0.0.0.0", PORT), Handler).serve_forever()
