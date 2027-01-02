#!/usr/bin/env python3
"""SmartGuard: SMART, storico e stima del rischio per NAS Asustor (solo stdlib)."""
import base64, csv, glob, hmac, io, json, logging, os, secrets, shlex, shutil, smtplib, sqlite3, ssl, subprocess, threading, time
from concurrent.futures import ThreadPoolExecutor
from email.message import EmailMessage
from logging.handlers import RotatingFileHandler
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
from urllib.request import Request, urlopen

VERSION = "1.4.0"  # deve corrispondere a version.py (verificato da build.py)
HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.environ.get("SG_DATA", "/usr/local/etc/smartguard")
PORT = int(os.environ.get("SG_PORT", "8787"))
INTERVAL = int(os.environ.get("SG_INTERVAL", "3600"))
TEMP_HDD = int(os.environ.get("SG_TEMP_HDD", "50"))
TEMP_SSD = int(os.environ.get("SG_TEMP_SSD", "70"))
WEBHOOK = os.environ.get("SG_WEBHOOK")
SMTP = os.environ.get("SG_SMTP")  # host[:port]
SMTP_TO = os.environ.get("SG_SMTP_TO")
SMTP_FROM = os.environ.get("SG_SMTP_FROM", "smartguard@localhost")
SMTP_USER = os.environ.get("SG_SMTP_USER")
SMTP_PASS = os.environ.get("SG_SMTP_PASS")
SMTP_TLS = os.environ.get("SG_SMTP_TLS") == "1"
NOTIFY_CMD = os.environ.get("SG_NOTIFY_CMD")  # comando custom, riceve il messaggio come ultimo argomento
CERT, KEY = os.environ.get("SG_CERT"), os.environ.get("SG_KEY")  # HTTPS opzionale
WORKERS = int(os.environ.get("SG_WORKERS", "8"))  # dischi interrogati in parallelo
SELFTEST_DAYS = int(os.environ.get("SG_SELFTEST_DAYS", "0"))  # self-test automatico ogni N giorni (0 = mai)
SELFTEST_KIND = os.environ.get("SG_SELFTEST_KIND", "short")  # short|long
MAXFAILS = int(os.environ.get("SG_MAXFAILS", "5"))  # tentativi di login prima del lockout
LOCKOUT = int(os.environ.get("SG_LOCKOUT", "300"))  # secondi di lockout
PATHS = os.environ.get("PATH", "") + ":/usr/builtin/sbin:/usr/sbin:/usr/local/sbin:/opt/sbin"
SMARTCTL = shutil.which("smartctl", path=PATHS)
RANK = {"buono": 0, "attenzione": 1, "critico": 2}
log = logging.getLogger("smartguard")
state, lock = {"disks": {}, "error": None, "error_detail": None, "updated": 0,
               "scanning": False, "version": VERSION}, threading.Lock()
fails = {}  # ip -> (tentativi, lockout_fino_a)

def load_config():
    """Config opzionale da $SG_CONFIG (default $SG_DATA/config.json): pesi, soglie e limiti."""
    cfg = {"weights": {"5": 20, "10": 15, "187": 25, "188": 10, "197": 35, "198": 35,
                       "199": 5, "media_errors": 35, "critical_warning": 60, "spare": 50,
                       "smart_failed": 90, "attr_below": 40, "growing": 20, "temp": 10},
           "levels": {"attenzione": 20, "critico": 60},
           "temp": {"hdd": TEMP_HDD, "ssd": TEMP_SSD},
           "wear": {"warn": 80, "crit": 100, "warn_pts": 20, "crit_pts": 40}}
    path = os.environ.get("SG_CONFIG", os.path.join(DATA, "config.json"))
    try:
        with open(path, encoding="utf-8") as f:
            user = json.load(f)
    except OSError:
        return cfg
    except ValueError as e:
        log.warning("config non valida (%s): %s", path, e)
        return cfg
    for k, v in user.items():
        if isinstance(v, dict) and isinstance(cfg.get(k), dict):
            cfg[k].update(v)
    return cfg

CFG = load_config()

def db():
    c = sqlite3.connect(os.path.join(DATA, "history.db"), timeout=20)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("CREATE TABLE IF NOT EXISTS h(serial TEXT, ts INT, data TEXT)")
    c.execute("CREATE INDEX IF NOT EXISTS hi ON h(serial, ts)")
    c.execute("CREATE TABLE IF NOT EXISTS t(serial TEXT PRIMARY KEY, ts INT)")  # ultimo self-test auto
    return c

def run(*args):
    """Esegue smartctl -j; non solleva mai eccezioni, in errore simula exit_status=2."""
    if not SMARTCTL:
        return {"smartctl": {"exit_status": 2}}
    try:
        p = subprocess.run([SMARTCTL, "-j", *args], capture_output=True, text=True, timeout=60)
        return json.loads(p.stdout or "{}")
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        log.warning("smartctl %s fallito: %s", args, e)
        return {"smartctl": {"exit_status": 2}}

def devices():
    found = [(d["name"], d.get("type")) for d in run("--scan-open").get("devices", [])]
    names = {n for n, _ in found}
    sd = glob.glob("/dev/sd[a-z]") + glob.glob("/dev/sd[a-z][a-z]")  # include sdaa, sdab...
    nvme = [n for n in glob.glob("/dev/nvme[0-9]*") if n[9:].isdigit()]
    for n in sd + (nvme or glob.glob("/dev/nvme[0-9]*")):  # senza char device usa i namespace
        if n not in names:
            found.append((n, None))
    return found

def parse(dev, j):
    attrs = {a["id"]: a for a in j.get("ata_smart_attributes", {}).get("table", [])}
    n = j.get("nvme_smart_health_information_log")
    rot = j.get("rotation_rate")
    st = j.get("ata_smart_data", {}).get("self_test", {}).get("status", {})
    d = {"dev": dev, "model": j.get("model_name", "?"), "serial": j.get("serial_number") or dev,
         "kind": "NVMe" if n else ("HDD" if rot else "SSD"),
         "size": j.get("user_capacity", {}).get("bytes", 0),
         "temp": j.get("temperature", {}).get("current"),
         "hours": j.get("power_on_time", {}).get("hours"),
         "passed": j.get("smart_status", {}).get("passed"), "m": {}, "wear": None,
         "test": st.get("string"), "test_pct": st.get("remaining_percent"), "attrs": []}
    if n:
        d["m"] = {k: n.get(k, 0) for k in ("critical_warning", "media_errors", "available_spare",
                  "available_spare_threshold", "num_err_log_entries", "unsafe_shutdowns")}
        d["wear"] = n.get("percentage_used")
        d["attrs"] = [["", k, "", "", "", v, ""] for k, v in n.items()]
    else:
        d["attrs"] = [[a["id"], a["name"], a.get("value"), a.get("worst"), a.get("thresh"),
                       a.get("raw", {}).get("string", a.get("raw", {}).get("value")),
                       a.get("when_failed") or ""]
                      for a in sorted(attrs.values(), key=lambda x: x["id"])]
        for i in (5, 10, 187, 188, 197, 198, 199):
            if i in attrs:
                raw = attrs[i]["raw"]["value"]
                d["m"][str(i)] = raw & 0xFFFF if i == 188 else raw
        d["failing"] = [a["name"] for a in attrs.values() if a.get("when_failed") == "now"]
        for page in j.get("ata_device_statistics", {}).get("pages", []):
            for s in page.get("table", []):
                if s.get("name") == "Percentage Used Endurance Indicator":
                    d["wear"] = s.get("value")
        if d["wear"] is None and d["kind"] == "SSD":
            for i in (231, 202, 177):
                if i in attrs:
                    d["wear"] = max(0, 100 - attrs[i]["value"]); break
    return d

def assess(d, hist):
    """Punteggio euristico 0-100 (non è una probabilità). hist: [(ts, disco)] dal più vecchio."""
    score, why, m = 0, [], d["m"]
    def add(p, key, arg=None):
        nonlocal score
        score += p; why.append([key] if arg is None else [key, arg])
    W, wr, tp = CFG["weights"], CFG["wear"], CFG["temp"]
    if d["passed"] is False: add(W["smart_failed"], "smart_failed")
    for name in d.get("failing", []): add(W["attr_below"], "attr_below", name)
    for k in ("5", "197", "198", "187", "188", "10", "199", "media_errors"):
        if m.get(k, 0) > 0: add(W.get(k, 0), "w_" + k, m[k])
    if m.get("critical_warning"): add(W["critical_warning"], "nvme_crit")
    if "available_spare" in m and m["available_spare"] <= m["available_spare_threshold"]:
        add(W["spare"], "spare")
    w = d["wear"]
    if w is not None and w >= wr["warn"]: add(wr["crit_pts"] if w >= wr["crit"] else wr["warn_pts"], "wear", w)
    t, limit = d["temp"], tp["hdd"] if d["kind"] == "HDD" else tp["ssd"]
    if t and t > limit: add(W["temp"], "temp", t)
    eta = None
    if hist:
        now = time.time()
        week = next((x for ts, x in hist if ts > now - 7 * 86400), None)
        if week:
            for k in ("5", "187", "197", "198", "media_errors", "unsafe_shutdowns", "num_err_log_entries"):
                if m.get(k, 0) > week["m"].get(k, 0):
                    add(W["growing"], "growing", k)
        ts0, old = hist[0]
        days = (now - ts0) / 86400
        if days >= 30 and w is not None and old.get("wear") is not None and w > old["wear"]:
            eta = max(0, round((100 - w) / ((w - old["wear"]) / days)))
    score = min(score, 100)
    lv = CFG["levels"]
    level = "critico" if score >= lv["critico"] else "attenzione" if score >= lv["attenzione"] else "buono"
    return {"score": score, "level": level, "why": why, "eta_days": eta}

def notify_if_changed(old, d):
    """Ritorna 'alert' se il livello peggiora, 'recovery' se torna 'buono', altrimenti None."""
    old_r, new_r = RANK.get(old.get("level", "buono"), 0), RANK.get(d["level"], 0)
    if new_r > old_r: return "alert"
    if new_r == 0 < old_r: return "recovery"
    return None

def notify(d, kind="alert"):
    """Avvisa via webhook, SMTP, syslog (eventi ADM) e/o comando custom."""
    msg = f"SmartGuard {kind.upper()}: {d['model']} ({d['dev']}) -> {d['level']} (score {d['score']})"
    log.info("notify: %s", msg)
    if shutil.which("logger", path=PATHS):  # syslog -> log eventi ADM, filtrabile dalle custom rules
        try:
            subprocess.run(["logger", "-t", "smartguard", "-p", "user.warning", msg], timeout=10)
        except Exception as e:
            log.warning("logger fallito: %s", e)
    if NOTIFY_CMD:
        try:
            subprocess.run(shlex.split(NOTIFY_CMD) + [msg], timeout=15)
        except Exception as e:
            log.warning("notify_cmd fallito: %s", e)
    if WEBHOOK:
        try:
            body = json.dumps({"text": msg, "disk": d}).encode()
            urlopen(Request(WEBHOOK, body, {"Content-Type": "application/json"}), timeout=10)
        except Exception as e:
            log.warning("webhook fallito: %s", e)
    if SMTP and SMTP_TO:
        try:
            host, _, port = SMTP.partition(":")
            m = EmailMessage()
            m["Subject"], m["From"], m["To"] = msg, SMTP_FROM, SMTP_TO
            m.set_content(msg)
            s = smtplib.SMTP(host, int(port or 25), timeout=10)
            if SMTP_TLS: s.starttls()
            if SMTP_USER: s.login(SMTP_USER, SMTP_PASS or "")
            s.send_message(m); s.quit()
        except Exception as e:
            log.warning("smtp fallito: %s", e)

def selftest(c, key, d):
    """Avvia il self-test periodico se abilitato e scaduto; non disturba i test in corso."""
    if not SELFTEST_DAYS or d.get("test_pct") is not None or "in progress" in (d.get("test") or ""):
        return
    row = c.execute("SELECT ts FROM t WHERE serial=?", (key,)).fetchone()
    if row and time.time() - row[0] < SELFTEST_DAYS * 86400:
        return
    r = run("-t", SELFTEST_KIND, *(["-d", d["type"]] if d["type"] else []), d["dev"])
    if not r.get("smartctl", {}).get("exit_status", 1) & 7:
        c.execute("INSERT OR REPLACE INTO t VALUES(?,?)", (key, int(time.time())))
        log.info("self-test %s avviato su %s", SELFTEST_KIND, d["dev"])

def fetch(dev, typ):
    """Interroga un disco; se non risponde riprova con -d sat (bridge USB)."""
    j = run("-x", "-n", "standby", *(["-d", typ] if typ else []), dev)
    if "model_name" not in j and j.get("smartctl", {}).get("exit_status"):
        j = run("-x", "-n", "standby", "-d", "sat", dev)
    return dev, typ, j

def placeholder(dev, typ, j):
    """Disco in standby o illeggibile: riusa i dati precedenti senza svegliarlo."""
    asleep = not j.get("smartctl", {}).get("exit_status")
    old = next((x for x in state["disks"].values() if x["dev"] == dev), None)
    base = old or {"dev": dev, "serial": dev, "model": "?", "kind": "?",
                   "size": 0, "temp": None, "hours": None, "passed": None,
                   "m": {}, "wear": None, "test": None, "test_pct": None, "score": 0,
                   "level": "buono" if asleep else "attenzione",
                   "why": [] if asleep else [["unreadable"]],
                   "eta_days": None, "temps": [], "scores": [], "type": typ}
    return {**base, "asleep": asleep}

def scan():
    if not SMARTCTL:
        state["error"] = "e_no_smartctl"
        return
    with lock:
        state["scanning"] = True
        try:
            seen, c = {}, db()
            devs = devices()
            with ThreadPoolExecutor(max_workers=max(1, min(WORKERS, len(devs)))) as ex:
                results = list(ex.map(lambda d: fetch(*d), devs))  # dischi in parallelo
            for dev, typ, j in results:
                if "model_name" not in j:
                    d = placeholder(dev, typ, j)
                    seen[d["serial"] if d["serial"] not in seen else dev] = d
                    continue
                d = parse(dev, j)
                key = d["serial"] if d["serial"] not in seen else dev  # seriali duplicati (box USB)
                rows = c.execute("SELECT ts,data FROM h WHERE serial=? AND ts>? ORDER BY ts",
                                 (key, time.time() - 180 * 86400)).fetchall()
                hist = [(ts, json.loads(x)) for ts, x in rows]
                a = assess(d, hist)
                rec = {"m": d["m"], "wear": d["wear"], "temp": d["temp"],
                       "hours": d["hours"], "score": a["score"]}
                c.execute("INSERT INTO h VALUES(?,?,?)", (key, int(time.time()), json.dumps(rec)))
                d.update(a, type=typ, asleep=False,
                         temps=[x.get("temp") for _, x in hist[-48:]] + [d["temp"]],
                         scores=[x.get("score") for _, x in hist[-48:]] + [a["score"]])
                seen[key] = d
                selftest(c, key, d)
            c.execute("DELETE FROM h WHERE ts<?", (time.time() - 365 * 86400,))
            c.commit(); c.close()
            prev = state["disks"]
            state.update(disks=seen, updated=int(time.time()), error_detail=None,
                         error=None if seen else "e_no_disks")
            log.info("scan: %d dischi", len(seen))
            for key, d in seen.items():
                kind = notify_if_changed(prev.get(key, {}), d)
                if kind:
                    notify(d, kind)
        except Exception as e:
            log.exception("scan fallita")
            state.update(error="e_read_failed", error_detail=str(e))
        finally:
            state["scanning"] = False

def password():
    os.makedirs(DATA, exist_ok=True)
    p = os.path.join(DATA, "password")
    if not os.path.exists(p):
        with open(os.open(p, os.O_WRONLY | os.O_CREAT, 0o600), "w") as f:
            f.write(secrets.token_urlsafe(9))
    with open(p) as f:
        return f.read().strip()

class H(BaseHTTPRequestHandler):
    def send(self, code, body, ctype="application/json", extra=None):
        self.send_response(code)
        if code == 401: self.send_header("WWW-Authenticate", 'Basic realm="SmartGuard"')
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.end_headers(); self.wfile.write(body)
    def authed(self):
        want = "Basic " + base64.b64encode(f"admin:{PW}".encode()).decode()
        ip = self.client_address[0]
        n, until = fails.get(ip, (0, 0))
        now = time.time()
        if now < until:
            self.send(429, b"Troppi tentativi, riprova piu tardi", "text/plain"); return False
        if until: n = 0  # lockout scaduto
        if hmac.compare_digest(self.headers.get("Authorization", "").encode(), want.encode()):
            fails.pop(ip, None); return True
        n += 1
        fails[ip] = (n, now + LOCKOUT if n >= MAXFAILS else 0)
        if n >= MAXFAILS: log.warning("lockout %s per %ds", ip, LOCKOUT)
        self.send(401, b"Accesso richiesto", "text/plain"); return False
    def history(self, q):
        serial, fmt = q.get("serial", [""])[0], q.get("format", ["json"])[0]
        try:
            days = min(int(q.get("days", ["365"])[0] or 365), 365)
        except ValueError:
            days = 365
        c = db()
        try:
            if serial:
                rows = c.execute("SELECT serial,ts,data FROM h WHERE serial=? AND ts>? ORDER BY ts",
                                 (serial, time.time() - days * 86400)).fetchall()
            else:
                rows = c.execute("SELECT serial,ts,data FROM h WHERE ts>? ORDER BY serial,ts",
                                 (time.time() - days * 86400,)).fetchall()
        finally:
            c.close()
        recs = [dict(json.loads(r[2]), serial=r[0], ts=r[1]) for r in rows]
        if fmt != "csv":
            return self.send(200, json.dumps(recs).encode())
        keys = sorted({k for r in recs for k in r.get("m", {})})
        buf = io.StringIO(); w = csv.writer(buf)
        w.writerow(["serial", "ts", "iso_time", "temp", "wear", "hours", "score"]
                   + ["m_" + k for k in keys])
        for r in recs:
            w.writerow([r["serial"], r["ts"],
                        time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["ts"])),
                        r.get("temp"), r.get("wear"), r.get("hours"), r.get("score")]
                       + [r.get("m", {}).get(k, "") for k in keys])
        self.send(200, buf.getvalue().encode(), "text/csv",
                  {"Content-Disposition": 'attachment; filename="smartguard_history.csv"'})
    def do_GET(self):
        if not self.authed(): return
        u = urlparse(self.path); p = u.path
        if p == "/":
            with open(os.path.join(HERE, "index.html"), "rb") as f: self.send(200, f.read(), "text/html")
        elif p == "/api/disks": self.send(200, json.dumps(state).encode())
        elif p == "/api/history": self.history(parse_qs(u.query))
        else: self.send(404, b"{}")
    def do_POST(self):
        if not self.authed(): return
        if self.headers.get("X-SG") != "1": return self.send(403, b"{}")  # anti CSRF
        u = urlparse(self.path); q = parse_qs(u.query)
        if u.path == "/api/scan":
            if not lock.locked():
                threading.Thread(target=scan, daemon=True).start()
            return self.send(200, b"{}")
        d = next((x for x in state["disks"].values() if x["serial"] == q.get("serial", [""])[0]), None)
        kind = q.get("kind", [""])[0]
        if u.path == "/api/test" and d and kind in ("short", "long"):
            r = run("-t", kind, *(["-d", d["type"]] if d["type"] else []), d["dev"])
            ok = not r.get("smartctl", {}).get("exit_status", 1) & 7
            return self.send(200 if ok else 500, b"{}")
        self.send(404, b"{}")

def loop():
    while True:
        scan(); time.sleep(INTERVAL)

if __name__ == "__main__":
    os.makedirs(DATA, exist_ok=True)
    fh = RotatingFileHandler(os.path.join(DATA, "smartguard.log"),
                             maxBytes=1 << 19, backupCount=2, encoding="utf-8")
    fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    log.addHandler(fh); log.addHandler(logging.StreamHandler()); log.setLevel(logging.INFO)
    log.info("avvio: porta=%d smartctl=%s", PORT, SMARTCTL)
    PW = password()
    threading.Thread(target=loop, daemon=True).start()
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), H)
    if CERT and KEY:  # HTTPS opzionale: SG_CERT + SG_KEY
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(CERT, KEY)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        log.info("TLS attivo (%s)", CERT)
    srv.serve_forever()
