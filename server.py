#!/usr/bin/env python3
"""
Carrilliza External - servidor de licencias (sin dependencias externas)

Endpoints:
  GET  /issue?hwid=XXXX           genera (o devuelve) una key de 4 horas ligada al HWID
  GET  /issue                     pagina para escribir el HWID y generar la key
  POST /activate                  {key, hwid} -> valida, activa y devuelve manifest
  POST /verify                    {key, hwid} -> valida licencia vigente
  GET  /manifest.json             version actual del cheat + sha256 + url de descarga
  GET  /download/Carrillizaext.exe descarga el exe publicado (alias /download/Externalxbox.exe)
  POST /admin/publish?token=...&version=1.0.1   (body = exe) publica actualizacion
  GET  /admin/keys?token=...      lista keys
  POST /admin/revoke?token=...&key=XXXX-...     revoca una key

Variables de entorno:
  PORT=8080
  BASE_URL=https://tu-dominio.com     (sin / final; se usa para la url de descarga)
  ADMIN_TOKEN=cambia-esto
  LICENSE_HOURS=4
  DATA_DIR=./data
  DIST_DIR=./dist
  SELF_PING=1                         (auto-ping a /health para no dormir en Render)
  SELF_PING_INTERVAL=300              (segundos entre auto-pings)
  GH_BACKUP_TOKEN=...                 (PAT con Contents RW en GH_BACKUP_REPO)
  DATA_SECRET=...                     (secreto para cifrar la db en GitHub)
"""
import base64
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import sys
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("PORT", "8080"))
BASE_URL = os.environ.get("BASE_URL", f"http://127.0.0.1:{PORT}").rstrip("/")
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "cambia-esto")
LANDING_TOKEN = os.environ.get("LANDING_TOKEN", "cambia-este-token-landing")
POSTBACK_TOKEN = os.environ.get("POSTBACK_TOKEN", LANDING_TOKEN + "-pb")
LICENSE_HOURS = float(os.environ.get("LICENSE_HOURS", "4"))
TICKET_TTL = int(os.environ.get("TICKET_TTL", "7200"))
ROOT = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("DATA_DIR", os.path.join(ROOT, "data"))
DIST_DIR = os.environ.get("DIST_DIR", os.path.join(ROOT, "dist"))
DB_FILE = os.path.join(DATA_DIR, "db.json")
MANIFEST_FILE = os.path.join(DIST_DIR, "manifest.json")
EXE_FILE = os.path.join(DIST_DIR, "Carrillizaext.exe")
# Respaldo opcional de la base (keys/tickets) en un repo de GitHub, cifrado,
# para que un reinicio de Render (disco efimero) no borre las keys.
GH_BACKUP_TOKEN = os.environ.get("GH_BACKUP_TOKEN", "")
GH_BACKUP_REPO = os.environ.get("GH_BACKUP_REPO", "crtop6870-gif/carrilliza")
GH_BACKUP_PATH = os.environ.get("GH_BACKUP_PATH", "cxdata/db.enc")
GH_BACKUP_BRANCH = os.environ.get("GH_BACKUP_BRANCH", "main")
DATA_SECRET = os.environ.get("DATA_SECRET", "")
GH_DIST_DIR = os.environ.get("GH_BACKUP_DIST_DIR", "cxdata")
SELF_PING = os.environ.get("SELF_PING", "1") != "0"
SELF_PING_INTERVAL = int(os.environ.get("SELF_PING_INTERVAL", "300"))

os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(DIST_DIR, exist_ok=True)

LOCK = threading.Lock()
STARTED_AT = time.time()
SELF_PING_STATS = {"attempts": 0, "ok": 0, "last_ok": 0, "last_err": 0, "last_error": ""}
ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def _empty_db():
    return {"keys": {}, "revoked": [], "tickets": {}}


def _gh_ready():
    return bool(GH_BACKUP_TOKEN and DATA_SECRET)


def _enc(data):
    key = hashlib.sha256(DATA_SECRET.encode("utf-8")).digest()
    nonce = secrets.token_bytes(16)
    stream = bytearray()
    ctr = 0
    while len(stream) < len(data):
        stream += hmac.new(key, nonce + ctr.to_bytes(4, "big"), hashlib.sha256).digest()
        ctr += 1
    return nonce + bytes(a ^ b for a, b in zip(data, stream))


def _dec(blob):
    key = hashlib.sha256(DATA_SECRET.encode("utf-8")).digest()
    if len(blob) < 17:
        raise ValueError("blob corto")
    nonce, body = blob[:16], blob[16:]
    stream = bytearray()
    ctr = 0
    while len(stream) < len(body):
        stream += hmac.new(key, nonce + ctr.to_bytes(4, "big"), hashlib.sha256).digest()
        ctr += 1
    return bytes(a ^ b for a, b in zip(body, stream))


def _gh_api(method, url, body=None, raw=False):
    headers = {
        "Authorization": "Bearer " + GH_BACKUP_TOKEN,
        "User-Agent": "carrilliza-license",
        "Accept": "application/vnd.github.raw" if raw else "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=20) as resp:
        return resp.read()


def _gh_pull_db(attempts=3):
    url = (f"https://api.github.com/repos/{GH_BACKUP_REPO}/contents/"
           f"{urllib.parse.quote(GH_BACKUP_PATH)}?ref={GH_BACKUP_BRANCH}")
    for i in range(attempts):
        try:
            raw = _gh_api("GET", url, raw=True)
            if not raw:
                return None
            # el archivo en el repo es el blob cifrado tal cual (la API ya
            # decodifica el base64 al subirlo), asi que no se decodifica otra vez
            db = json.loads(_dec(raw).decode("utf-8"))
            if not isinstance(db, dict):
                return None
            db.setdefault("keys", {})
            db.setdefault("revoked", [])
            db.setdefault("tickets", {})
            return db
        except Exception as e:
            print(f"[backup] pull err ({i + 1}/{attempts}): {e}", flush=True)
            if "404" in str(e):
                return None
            time.sleep(1 + i)
    return None


def _gh_push_db(db):
    url = f"https://api.github.com/repos/{GH_BACKUP_REPO}/contents/{urllib.parse.quote(GH_BACKUP_PATH)}"
    sha = None
    try:
        cur = json.loads(_gh_api("GET", url + f"?ref={GH_BACKUP_BRANCH}").decode("utf-8"))
        if isinstance(cur, dict):
            sha = cur.get("sha")
    except Exception:
        pass
    # no pisar un respaldo con datos con una base vacia (p.ej. si fallo la carga)
    if sha and not db.get("keys") and not db.get("tickets"):
        print("[backup] push omitido: base vacia y respaldo existente", flush=True)
        return
    payload = {
        "message": "cx: sync data",
        "content": base64.b64encode(_enc(json.dumps(db).encode("utf-8"))).decode("ascii"),
        "branch": GH_BACKUP_BRANCH,
    }
    if sha:
        payload["sha"] = sha
    try:
        _gh_api("PUT", url, body=payload)
    except Exception as e:
        print(f"[backup] push err: {e}", flush=True)


def _gh_put_file(path, data, message):
    url = f"https://api.github.com/repos/{GH_BACKUP_REPO}/contents/{urllib.parse.quote(path)}"
    sha = None
    try:
        cur = json.loads(_gh_api("GET", url + f"?ref={GH_BACKUP_BRANCH}").decode("utf-8"))
        if isinstance(cur, dict):
            sha = cur.get("sha")
    except Exception:
        pass
    payload = {
        "message": message,
        "content": base64.b64encode(data).decode("ascii"),
        "branch": GH_BACKUP_BRANCH,
    }
    if sha:
        payload["sha"] = sha
    _gh_api("PUT", url, body=payload)


def _gh_get_file(path):
    url = (f"https://api.github.com/repos/{GH_BACKUP_REPO}/contents/"
           f"{urllib.parse.quote(path)}?ref={GH_BACKUP_BRANCH}")
    return _gh_api("GET", url, raw=True)


_dist_last_try = 0.0


def _gh_pull_dist():
    if not _gh_ready():
        return False
    try:
        mraw = _gh_get_file(GH_DIST_DIR + "/manifest.json")
        exe = _gh_get_file(GH_DIST_DIR + "/Carrillizaext.exe")
        m = json.loads(mraw.decode("utf-8"))
        if not isinstance(m, dict) or not m.get("sha256"):
            return False
        if hashlib.sha256(exe).hexdigest() != m.get("sha256"):
            print("[dist] pull err: sha256 no coincide", flush=True)
            return False
        if m.get("size") and int(m["size"]) != len(exe):
            print("[dist] pull err: tamano no coincide", flush=True)
            return False
        os.makedirs(DIST_DIR, exist_ok=True)
        tmp = EXE_FILE + ".tmp"
        with open(tmp, "wb") as f:
            f.write(exe)
        os.replace(tmp, EXE_FILE)
        tmp = MANIFEST_FILE + ".tmp"
        with open(tmp, "wb") as f:
            f.write(mraw)
        os.replace(tmp, MANIFEST_FILE)
        print(f"[dist] recuperado de GitHub version={m.get('version')}", flush=True)
        return True
    except Exception as e:
        print(f"[dist] pull err: {e}", flush=True)
        return False


def ensure_dist():
    global _dist_last_try
    if os.path.exists(EXE_FILE) and os.path.exists(MANIFEST_FILE):
        return True
    if not _gh_ready():
        return False
    if time.time() - _dist_last_try < 60:
        return False
    _dist_last_try = time.time()
    return _gh_pull_dist()


def _gh_push_dist():
    if not _gh_ready():
        return False
    try:
        with open(EXE_FILE, "rb") as f:
            exe = f.read()
        with open(MANIFEST_FILE, "rb") as f:
            man = f.read()
        _gh_put_file(GH_DIST_DIR + "/Carrillizaext.exe", exe, "cx: sync cheat")
        _gh_put_file(GH_DIST_DIR + "/manifest.json", man, "cx: sync manifest")
        return True
    except Exception as e:
        print(f"[dist] push err: {e}", flush=True)
        return False


def _write_local(db):
    tmp = DB_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(db, f, indent=1)
    os.replace(tmp, DB_FILE)


_gh_loaded = False


def load_db():
    global _gh_loaded
    if not os.path.exists(DB_FILE):
        if not _gh_loaded:
            _gh_loaded = True
            if _gh_ready():
                db = _gh_pull_db()
                if db:
                    try:
                        _write_local(db)
                    except Exception:
                        pass
                    return db
        return _empty_db()
    try:
        with open(DB_FILE, "r", encoding="utf-8") as f:
            db = json.load(f)
            db.setdefault("keys", {})
            db.setdefault("revoked", [])
            db.setdefault("tickets", {})
            return db
    except Exception:
        return _empty_db()


def save_db(db, cloud=True):
    _write_local(db)
    if cloud and _gh_ready():
        _gh_push_db(db)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def get_manifest():
    ensure_dist()
    m = None
    if os.path.exists(MANIFEST_FILE):
        try:
            with open(MANIFEST_FILE, "r", encoding="utf-8") as f:
                m = json.load(f)
        except Exception:
            m = None
    if m is None and os.path.exists(EXE_FILE):
        m = {
            "version": "1.0.0",
            "file": "Carrillizaext.exe",
            "sha256": sha256_file(EXE_FILE),
            "size": os.path.getsize(EXE_FILE),
            "url": "/download/Carrillizaext.exe",
            "published_at": int(time.time()),
        }
        with open(MANIFEST_FILE, "w", encoding="utf-8") as f:
            json.dump(m, f, indent=1)
    if m is None:
        return None
    m = dict(m)
    if m.get("url", "").startswith("/"):
        m["url"] = BASE_URL + m["url"]
    return m


def norm_key(k):
    k = re.sub(r"[^A-Za-z0-9]", "", (k or "")).upper()
    if len(k) != 16:
        return (k or "").upper()
    return "-".join(k[i:i + 4] for i in range(0, 16, 4))


def norm_hwid(h):
    h = re.sub(r"[^A-Za-z0-9\-]", "", (h or "")).upper()
    return h


def valid_hwid(h):
    return bool(re.fullmatch(r"[A-Z0-9\-]{12,64}", h))


def gen_key():
    while True:
        raw = "".join(secrets.choice(ALPHABET) for _ in range(16))
        k = "-".join(raw[i:i + 4] for i in range(0, 16, 4))
        if not os.path.exists(DB_FILE) or k not in load_db()["keys"]:
            return k


def gen_ticket():
    return secrets.token_urlsafe(24)


def create_ticket(ip=""):
    """Crea un ticket de un solo uso. Solo sirve si LootLabs manda el postback
    con ese click_id y luego la landing lo canjea por una key."""
    now = int(time.time())
    with LOCK:
        db = load_db()
        tickets = db["tickets"]
        # limpiar viejos
        for tid in [t for t, r in tickets.items() if r.get("expires", 0) + 7200 < now]:
            tickets.pop(tid, None)
        # limite por IP: max 12 tickets por hora
        if ip:
            recent = [r for r in tickets.values() if r.get("ip") == ip and r.get("created", 0) > now - 3600]
            if len(recent) >= 12:
                return None
        tid = gen_ticket()
        tickets[tid] = {
            "created": now,
            "expires": now + TICKET_TTL,
            "ip": ip,
            "completed": False,
            "used": False,
        }
        save_db(db, cloud=False)
        return tid


def get_ticket(tid):
    with LOCK:
        db = load_db()
        rec = db["tickets"].get(tid)
        if not rec:
            return None
        if rec.get("expires", 0) < int(time.time()):
            return None
        return dict(rec)


def complete_ticket(tid, ip="", unique_id=""):
    now = int(time.time())
    with LOCK:
        db = load_db()
        rec = db["tickets"].get(tid)
        if not rec or rec.get("expires", 0) < now or rec.get("used"):
            return False
        rec["completed"] = True
        rec["completed_at"] = now
        rec["postback_ip"] = ip
        rec["unique_id"] = unique_id
        db["tickets"][tid] = rec
        save_db(db, cloud=False)
        return True


def consume_ticket(tid):
    """Devuelve (ok, code). Marca el ticket como usado solo si estaba completado."""
    now = int(time.time())
    with LOCK:
        db = load_db()
        rec = db["tickets"].get(tid)
        if not rec:
            return False, "TICKET_INVALIDO"
        if rec.get("used"):
            return False, "TICKET_USADO"
        if rec.get("expires", 0) < now:
            return False, "TICKET_EXPIRADO"
        if not rec.get("completed"):
            return False, "TICKET_PENDIENTE"
        rec["used"] = True
        rec["used_at"] = now
        db["tickets"][tid] = rec
        save_db(db, cloud=False)
        return True, ""


def claim_ticket_for_ip(ip):
    """Respaldo cuando la landing pierde la cookie cx_ticket (navegador distinto,
    cookie vencida, etc.): canjea el ticket completado mas reciente de esa IP.
    Devuelve (ticket_id, code)."""
    if not ip:
        return None, "SIN_TAREA"
    now = int(time.time())
    with LOCK:
        db = load_db()
        best = None
        pending = False
        recent_any = False
        for tid, rec in db["tickets"].items():
            if rec.get("used") or rec.get("expires", 0) < now:
                continue
            try:
                created = int(rec.get("created", 0))
            except Exception:
                created = 0
            if created >= now - 900:
                recent_any = True
            same_ip = (rec.get("ip") == ip)
            if not rec.get("completed"):
                if same_ip:
                    pending = True
                continue
            # misma IP: vale mientras el ticket no expire. Otra IP (cookie perdida,
            # IP cambiada por CGNAT/datos moviles, reinicio del servidor): solo si la
            # tarea se completo hace muy poco, para no cruzar tickets entre usuarios.
            if not same_ip:
                try:
                    done_at = int(rec.get("completed_at", 0))
                except Exception:
                    done_at = 0
                if done_at < now - 900:
                    continue
            if best is None or rec.get("completed_at", 0) > db["tickets"][best].get("completed_at", 0):
                best = tid
        if best is None:
            if pending or recent_any:
                return None, "PENDIENTE"
            return None, "SIN_TAREA"
        rec = db["tickets"][best]
        rec["used"] = True
        rec["used_at"] = now
        db["tickets"][best] = rec
        save_db(db, cloud=False)
        return best, ""


def issue_key(hwid, hours=None, ip="", source="admin"):
    """Genera una key nueva. Si hwid viene vacio queda SIN ligar y se ata al
    primer dispositivo que la active. Si hwid viene, reutiliza la key activa
    de ese mismo hwid. hours permite duracion personalizada (solo admin)."""
    now = int(time.time())
    dur = float(hours) if hours else LICENSE_HOURS
    if dur <= 0: dur = LICENSE_HOURS
    with LOCK:
        db = load_db()
        if hwid:
            for k, rec in db["keys"].items():
                if rec.get("hwid") == hwid and rec.get("expires", 0) > now and k not in db.get("revoked", []):
                    return k, rec
        key = gen_key()
        rec = {
            "hwid": hwid or "",
            "issued": now,
            "expires": now + int(dur * 3600),
            "hours": dur,
            "activated": False,
            "last_seen": 0,
            "ip": (ip or "")[:64],
            "source": (source or "")[:32],
        }
        db["keys"][key] = rec
        save_db(db)
        return key, rec


PAGE_CSS = """
*{box-sizing:border-box}body{margin:0;background:#0d0d11;color:#f2f2f5;font-family:'Segoe UI',Arial,sans-serif;
display:flex;min-height:100vh;align-items:center;justify-content:center}
.card{width:min(520px,94vw);background:#16161c;border:1px solid #2a2a35;border-radius:16px;padding:28px;
box-shadow:0 18px 60px rgba(0,0,0,.5)}
h1{margin:0 0 4px;font-size:24px;letter-spacing:.5px}
h1 span{color:#e8263a}
p{color:#a9a9b8;font-size:14px;line-height:1.45;margin:8px 0}
label{display:block;font-size:12px;color:#8f8f9f;margin:16px 0 6px;text-transform:uppercase;letter-spacing:1px}
input{width:100%;padding:12px 14px;border-radius:10px;border:1px solid #333342;background:#0f0f14;color:#fff;
font-size:15px;outline:none;font-family:Consolas,monospace}
input:focus{border-color:#e8263a}
.btn{display:inline-block;margin-top:18px;width:100%;padding:13px;border:0;border-radius:10px;cursor:pointer;
background:linear-gradient(135deg,#e8263a,#a8122a);color:#fff;font-weight:700;font-size:15px;text-align:center;
text-decoration:none}
.btn:hover{filter:brightness(1.12)}
.keybox{margin-top:18px;padding:18px;border-radius:12px;background:#0f0f14;border:1px dashed #e8263a;
font-family:Consolas,monospace;font-size:26px;letter-spacing:2px;text-align:center;color:#fff;user-select:all}
.small{font-size:12px;color:#8f8f9f;margin-top:12px;line-height:1.5}
.ok{color:#5cff9a}.warn{color:#ffbe1e}
"""


def render_page(title, body):
    return f"""<!doctype html><html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)}</title><style>{PAGE_CSS}</style></head>
<body><div class="card">{body}</div></body></html>"""


def page_issue_form(message=""):
    body = f"""
    <h1>Carrilliza <span>External</span></h1>
    <p>Completa el paso de LootLabs y luego pega aqui tu HWID para recibir una key de {int(LICENSE_HOURS)} horas.</p>
    {f'<p class="warn">{html.escape(message)}</p>' if message else ''}
    <form method="POST" action="/issue">
      <label>Tu HWID (copialo del loader)</label>
      <input name="hwid" placeholder="XXXX-XXXX-XXXX-..." autocomplete="off" required>
      <button class="btn" type="submit">Generar mi key</button>
    </form>
    <div class="small">La key queda ligada a esta PC. Si la usas en otra PC no funcionara.</div>
    """
    return render_page("Carrilliza External - Obtener key", body)


def page_key(key, rec):
    rem = max(0, rec["expires"] - int(time.time()))
    mins = rem // 60
    if rec.get("hwid"):
        bind = f"Ligada a: {html.escape(rec['hwid'])}"
    else:
        bind = "Sin ligar: se atara al primer dispositivo que la use."
    body = f"""
    <h1>Carrilliza <span>External</span></h1>
    <p class="ok">Pago verificado. Esta es tu key:</p>
    <div class="keybox" id="key">{html.escape(key)}</div>
    <button class="btn" onclick="navigator.clipboard.writeText(document.getElementById('key').innerText).then(()=>{{this.innerText='Copiado al portapapeles';}}).catch(()=>{{this.innerText='Selecciona y copia la key';}});">Copiar key</button>
    <div class="small">Key valida por {rec.get('hours', LICENSE_HOURS)} horas (aprox. {mins} min restantes).<br>
    {bind}<br><br>
    Vuelve al loader, pega la key y pulsa <b>Entrar</b>.</div>
    """
    return render_page("Carrilliza External - Tu key", body)


def page_newkey():
    body = f"""
    <h1>Carrilliza <span>External</span></h1>
    <p>Completaste la tarea. Pulsa el boton para recibir tu key de {int(LICENSE_HOURS)} horas.</p>
    <form method="POST" action="">
      <button class="btn" type="submit">Generar mi key</button>
    </form>
    <div class="small">La key se ata automaticamente al primer dispositivo que la use. No hace falta escribir nada.</div>
    """
    return render_page("Carrilliza External - Obtener key", body)


class Handler(BaseHTTPRequestHandler):
    server_version = "CarrillizaLicense/1.0"

    def log_message(self, fmt, *args):
        sys.stdout.write("[%s] %s\n" % (time.strftime("%H:%M:%S"), fmt % args))
        sys.stdout.flush()

    def _send(self, code, body=b"", ctype="application/json", headers=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(body)
        except Exception:
            pass

    def _json(self, code, obj):
        self._send(code, json.dumps(obj).encode("utf-8"), "application/json")

    def _html(self, code, text):
        self._send(code, text.encode("utf-8"), "text/html; charset=utf-8")

    def _body(self, limit=300 * 1024 * 1024):
        n = int(self.headers.get("Content-Length") or 0)
        if n < 0 or n > limit:
            return None
        return self.rfile.read(n) if n else b""

    def _read_json(self):
        raw = self._body(1024 * 64)
        if not raw:
            return {}
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return {}

    def _check_admin(self, qs):
        tok = (qs.get("token") or [""])[0]
        return tok == ADMIN_TOKEN

    def _check_landing(self, qs):
        tok = (qs.get("token") or [""])[0]
        return tok == LANDING_TOKEN or tok == ADMIN_TOKEN

    def _client_ip(self):
        xff = self.headers.get("X-Forwarded-For", "")
        if xff:
            return xff.split(",")[0].strip()[:64]
        try:
            return str(self.client_address[0])[:64]
        except Exception:
            return ""

    # ---------------- GET ----------------
    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        path = u.path
        qs = urllib.parse.parse_qs(u.query)

        if path == "/" or path == "/health":
            return self._json(200, {
                "ok": True,
                "service": "carrilliza-license",
                "version": "2026-12-26-unrevoke",
                "uptime": int(time.time() - STARTED_AT),
                "self_ping": dict(SELF_PING_STATS),
            })

        if path == "/issue":
            if not self._check_landing(qs):
                return self._html(403, page_issue_form("Acceso no autorizado."))
            hwid = norm_hwid((qs.get("hwid") or [""])[0])
            if hwid:
                if not valid_hwid(hwid):
                    return self._html(400, page_issue_form("HWID invalido."))
                key, rec = issue_key(hwid, ip=self._client_ip(), source="issue")
                return self._html(200, page_key(key, rec))
            return self._html(200, page_issue_form())

        if path == "/newkey":
            if not self._check_landing(qs):
                return self._json(403, {"ok": False, "error": "FORBIDDEN"})
            return self._html(200, page_newkey())

        if path == "/start":
            if not self._check_landing(qs):
                return self._json(403, {"ok": False, "error": "FORBIDDEN"})
            ip = (qs.get("ip") or [""])[0][:64]
            tid = create_ticket(ip)
            if not tid:
                return self._json(429, {"ok": False, "error": "DEMASIADOS_INTENTOS"})
            rec = get_ticket(tid) or {}
            return self._json(200, {
                "ok": True,
                "ticket": tid,
                "expires": rec.get("expires", int(time.time()) + TICKET_TTL),
            })

        if path == "/ticket_status":
            if not self._check_landing(qs):
                return self._json(403, {"ok": False, "error": "FORBIDDEN"})
            tid = (qs.get("ticket") or [""])[0]
            rec = get_ticket(tid)
            if not rec:
                return self._json(404, {"ok": False, "error": "TICKET_INVALIDO"})
            return self._json(200, {
                "ok": True,
                "completed": bool(rec.get("completed")),
                "used": bool(rec.get("used")),
                "expires": rec.get("expires", 0),
            })

        if path == "/claim":
            if not self._check_landing(qs):
                return self._json(403, {"ok": False, "error": "FORBIDDEN"})
            ip = (qs.get("ip") or [""])[0][:64]
            tid, code = claim_ticket_for_ip(ip)
            if not tid:
                return self._json(409 if code == "PENDIENTE" else 404,
                                  {"ok": False, "error": code})
            trec = get_ticket(tid) or {}
            key, rec = issue_key("", ip=(trec.get("ip") or ip), source="landing")
            return self._json(200, {
                "ok": True,
                "key": key,
                "expires": rec["expires"],
                "hours": rec.get("hours", LICENSE_HOURS),
            })

        if path == "/postback" or path.startswith("/postback/"):
            tok = (qs.get("token") or [""])[0]
            if not tok and path.startswith("/postback/"):
                tok = path[len("/postback/"):]
            if tok != POSTBACK_TOKEN:
                return self._json(403, {"ok": False, "error": "FORBIDDEN"})
            click_id = (qs.get("click_id") or [""])[0]
            ip = (qs.get("ip") or [""])[0][:64]
            unique_id = (qs.get("unique_id") or [""])[0][:128]
            if not click_id:
                return self._json(400, {"ok": False, "error": "FALTA_CLICK_ID"})
            ok = complete_ticket(click_id, ip, unique_id)
            return self._json(200, {"ok": ok})

        if path == "/manifest.json":
            m = get_manifest()
            if not m:
                return self._json(503, {"ok": False, "error": "SIN_ACTUALIZACION"})
            return self._json(200, m)

        if path in ("/download/Carrillizaext.exe", "/download/Externalxbox.exe"):
            if not os.path.exists(EXE_FILE):
                ensure_dist()
            if not os.path.exists(EXE_FILE):
                return self._json(404, {"ok": False, "error": "NO_ENCONTRADO"})
            with open(EXE_FILE, "rb") as f:
                data = f.read()
            return self._send(200, data, "application/octet-stream", {
                "Content-Disposition": 'attachment; filename="Carrillizaext.exe"'
            })

        if path == "/admin/keys":
            if not self._check_admin(qs):
                return self._json(403, {"ok": False, "error": "FORBIDDEN"})
            with LOCK:
                db = load_db()
            return self._json(200, {"ok": True, "keys": db["keys"], "revoked": db.get("revoked", []),
                                     "tickets": db.get("tickets", {})})

        return self._json(404, {"ok": False, "error": "NO_ENCONTRADO"})

    # ---------------- POST ----------------
    def do_POST(self):
        u = urllib.parse.urlsplit(self.path)
        path = u.path
        qs = urllib.parse.parse_qs(u.query)

        if path == "/newkey":
            raw = self._body(1024 * 64) or b""
            form = urllib.parse.parse_qs(raw.decode("utf-8", "replace"))
            tok = (qs.get("token") or form.get("token") or [""])[0]
            if not (tok == LANDING_TOKEN or tok == ADMIN_TOKEN):
                return self._json(403, {"ok": False, "error": "FORBIDDEN"})
            ticket = (qs.get("ticket") or form.get("ticket") or [""])[0]
            is_admin = (tok == ADMIN_TOKEN)
            custom_hours = None
            if is_admin:
                hraw = (qs.get("hours") or form.get("hours") or [""])[0]
                if hraw:
                    try:
                        custom_hours = max(0.1, min(float(hraw), 24 * 365 * 10))
                    except Exception:
                        custom_hours = None
            ticket_ip = ""
            from_landing = not (is_admin and not ticket)
            if from_landing:
                if not ticket:
                    return self._json(403, {"ok": False, "error": "TICKET_REQUERIDO"})
                trec = get_ticket(ticket) or {}
                ticket_ip = trec.get("ip", "")
                ok, code = consume_ticket(ticket)
                if not ok:
                    return self._json(403, {"ok": False, "error": code})
            issue_ip = ticket_ip if from_landing else self._client_ip()
            key, rec = issue_key("", custom_hours, ip=issue_ip, source=("landing" if from_landing else "admin"))
            with LOCK:
                db = load_db()
                db["keys"][key]["hwid"] = ""
                save_db(db, cloud=False)
            fmt = (qs.get("format") or form.get("format") or [""])[0]
            if fmt == "html":
                return self._html(200, page_key(key, rec))
            return self._json(200, {
                "ok": True,
                "key": key,
                "expires": rec["expires"],
                "hours": rec.get("hours", LICENSE_HOURS),
            })

        if path == "/issue":
            raw = self._body(1024 * 64) or b""
            form = urllib.parse.parse_qs(raw.decode("utf-8", "replace"))
            tok = (qs.get("token") or form.get("token") or [""])[0]
            if not (tok == LANDING_TOKEN or tok == ADMIN_TOKEN):
                return self._html(403, page_issue_form("Acceso no autorizado."))
            hwid = norm_hwid((form.get("hwid") or (qs.get("hwid") or [""]))[0])
            if not valid_hwid(hwid):
                return self._html(400, page_issue_form("HWID invalido."))
            key, rec = issue_key(hwid, ip=self._client_ip(), source="issue")
            return self._html(200, page_key(key, rec))

        if path == "/activate" or path == "/verify":
            d = self._read_json()
            key = norm_key(d.get("key"))
            hwid = norm_hwid(d.get("hwid"))
            if not key or not hwid:
                return self._json(400, {"ok": False, "error": "FALTAN_DATOS"})
            now = int(time.time())
            is_verify = (path == "/verify")
            with LOCK:
                db = load_db()
                if key in db.get("revoked", []):
                    return self._json(403, {"ok": False, "error": "KEY_REVOCADA"})
                rec = db["keys"].get(key)
                if not rec:
                    return self._json(403, {"ok": False, "error": "KEY_INVALIDA"})
                owner = rec.get("hwid") or ""
                if owner and owner != hwid:
                    return self._json(403, {"ok": False, "error": "KEY_LIGADA_A_OTRA_PC"})
                if not owner:
                    # key nueva sin ligar: solo se ata en /activate, nunca en /verify
                    if is_verify:
                        return self._json(403, {"ok": False, "error": "KEY_SIN_ACTIVAR"})
                    rec["hwid"] = hwid
                if now > rec.get("expires", 0):
                    return self._json(403, {"ok": False, "error": "KEY_EXPIRADA", "expires": rec.get("expires", 0)})
                rec["last_seen"] = now
                rec["last_ip"] = self._client_ip()
                if not rec.get("activated_at"):
                    rec["activated_at"] = now
                if not rec.get("activated_ip"):
                    rec["activated_ip"] = rec["last_ip"]
                rec["activated"] = True
                db["keys"][key] = rec
                save_db(db, cloud=not is_verify)
            m = get_manifest()
            return self._json(200, {
                "ok": True,
                "key": key,
                "expires": rec["expires"],
                "expires_in": max(0, rec["expires"] - now),
                "server_time": now,
                "manifest": m,
            })

        if path == "/admin/publish":
            if not self._check_admin(qs):
                return self._json(403, {"ok": False, "error": "FORBIDDEN"})
            data = self._body()
            if not data or len(data) < 1024 or data[:2] != b"MZ":
                return self._json(400, {"ok": False, "error": "EXE_INVALIDO"})
            version = (qs.get("version") or [time.strftime("%Y.%m.%d-%H%M")])[0]
            tmp = EXE_FILE + ".tmp"
            with open(tmp, "wb") as f:
                f.write(data)
            os.replace(tmp, EXE_FILE)
            m = {
                "version": version,
                "file": "Carrillizaext.exe",
                "sha256": hashlib.sha256(data).hexdigest(),
                "size": len(data),
                "url": "/download/Carrillizaext.exe",
                "published_at": int(time.time()),
            }
            with open(MANIFEST_FILE, "w", encoding="utf-8") as f:
                json.dump(m, f, indent=1)
            _gh_push_dist()
            return self._json(200, {"ok": True, "manifest": get_manifest()})

        if path == "/admin/import":
            if not self._check_admin(qs):
                return self._json(403, {"ok": False, "error": "FORBIDDEN"})
            d = self._read_json()
            if not isinstance(d, dict) or not isinstance(d.get("keys"), dict):
                return self._json(400, {"ok": False, "error": "DATOS_INVALIDOS"})
            now = int(time.time())
            with LOCK:
                db = load_db()
                added = 0
                for k, rec in d["keys"].items():
                    kk = norm_key(k)
                    if not kk or not isinstance(rec, dict):
                        continue
                    rec = dict(rec)
                    rec.setdefault("issued", now)
                    rec.setdefault("expires", now + int(LICENSE_HOURS * 3600))
                    rec.setdefault("hwid", "")
                    rec.setdefault("activated", bool(rec.get("hwid")))
                    rec.setdefault("last_seen", 0)
                    db["keys"][kk] = rec
                    added += 1
                for r in (d.get("revoked") or []):
                    rr = norm_key(r)
                    if rr and rr not in db["revoked"]:
                        db["revoked"].append(rr)
                # tickets (tareas en curso / completadas): solo se agregan los que
                # faltan, nunca se pisan los que ya existen en el servidor
                tk = d.get("tickets")
                if isinstance(tk, dict):
                    tks = db.setdefault("tickets", {})
                    for tid, rec in tk.items():
                        if isinstance(tid, str) and isinstance(rec, dict) and tid not in tks:
                            tks[tid] = rec
                save_db(db)
                total = len(db["keys"])
            return self._json(200, {"ok": True, "imported": added, "total": total})

        if path == "/admin/revoke":
            if not self._check_admin(qs):
                return self._json(403, {"ok": False, "error": "FORBIDDEN"})
            key = norm_key((qs.get("key") or [""])[0])
            with LOCK:
                db = load_db()
                if key in db["keys"]:
                    rev = db.setdefault("revoked", [])
                    if key not in rev:
                        rev.append(key)
                    save_db(db)
                    return self._json(200, {"ok": True, "revoked": key})
            return self._json(404, {"ok": False, "error": "KEY_INVALIDA"})

        if path == "/admin/unrevoke":
            if not self._check_admin(qs):
                return self._json(403, {"ok": False, "error": "FORBIDDEN"})
            key = norm_key((qs.get("key") or [""])[0])
            with LOCK:
                db = load_db()
                if key in db["keys"]:
                    rev = db.setdefault("revoked", [])
                    if key in rev:
                        rev.remove(key)
                        save_db(db)
                    return self._json(200, {"ok": True, "unrevoked": key, "revoked": False})
            return self._json(404, {"ok": False, "error": "KEY_INVALIDA"})

        return self._json(404, {"ok": False, "error": "NO_ENCONTRADO"})


def _self_ping_loop():
    url = BASE_URL.rstrip("/") + "/health"
    time.sleep(min(20, max(5, SELF_PING_INTERVAL)))
    while True:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "carrilliza-selfping"})
            with urllib.request.urlopen(req, timeout=30) as resp:
                resp.read()
            SELF_PING_STATS["attempts"] += 1
            SELF_PING_STATS["ok"] += 1
            SELF_PING_STATS["last_ok"] = int(time.time())
            SELF_PING_STATS["last_error"] = ""
            print(f"[selfping] ok {time.strftime('%H:%M:%S')}", flush=True)
        except Exception as e:
            SELF_PING_STATS["attempts"] += 1
            SELF_PING_STATS["last_err"] += 1
            SELF_PING_STATS["last_error"] = str(e)[:200]
            print(f"[selfping] err {time.strftime('%H:%M:%S')}: {e}", flush=True)
        time.sleep(max(30, SELF_PING_INTERVAL))


def _start_self_ping():
    if not SELF_PING:
        return False
    low = BASE_URL.lower()
    if ("127.0.0.1" in low or "localhost" in low) and os.environ.get("SELF_PING_FORCE") != "1":
        return False
    threading.Thread(target=_self_ping_loop, name="selfping", daemon=True).start()
    return True


def main():
    load_db()
    ensure_dist()
    m = get_manifest()
    print(f" Backup GH  : {'ON ' + GH_BACKUP_REPO if _gh_ready() else 'OFF'}", flush=True)
    print(f" Self-ping  : {'ON cada ' + str(SELF_PING_INTERVAL) + 's' if _start_self_ping() else 'OFF'}", flush=True)
    print("=" * 60)
    print(" Carrilliza External - License Server")
    print(f" URL base   : {BASE_URL}")
    print(f" Admin token: {ADMIN_TOKEN}")
    print(f" Landing tok: {LANDING_TOKEN}")
    print(f" Licencia   : {LICENSE_HOURS:g} horas")
    print(f" Cheat      : {(m or {}).get('version', 'NO PUBLICADO')}")
    print("=" * 60)
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
