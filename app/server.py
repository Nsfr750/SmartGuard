#!/usr/bin/env python3
"""SmartGuard: SMART, storico e stima del rischio per NAS Asustor (solo stdlib)."""
import base64, glob, hmac, json, os, secrets, shutil, sqlite3, subprocess, threading, time
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.environ.get("SG_DATA", "/usr/local/etc/smartguard")
PORT = int(os.environ.get("SG_PORT", "8787"))
INTERVAL = 3600
PATHS = os.environ.get("PATH", "") + ":/usr/builtin/sbin:/usr/sbin:/usr/local/sbin:/opt/sbin"
SMARTCTL = shutil.which("smartctl", path=PATHS)
state, lock = {"disks": {}, "error": None, "error_detail": None, "updated": 0}, threading.Lock()

def db():
    c = sqlite3.connect(os.path.join(DATA, "history.db"), timeout=20)
    c.execute("CREATE TABLE IF NOT EXISTS h(serial TEXT, ts INT, data TEXT)")
    return c

def run(*args):
    p = subprocess.run([SMARTCTL, "-j", *args], capture_output=True, text=True, timeout=60)
    return json.loads(p.stdout or "{}")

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
    d = {"dev": dev, "model": j.get("model_name", "?"), "serial": j.get("serial_number") or dev,
         "kind": "NVMe" if n else ("HDD" if rot else "SSD"),
         "size": j.get("user_capacity", {}).get("bytes", 0),
         "temp": j.get("temperature", {}).get("current"),
         "hours": j.get("power_on_time", {}).get("hours"),
         "passed": j.get("smart_status", {}).get("passed"), "m": {}, "wear": None,
         "test": j.get("ata_smart_data", {}).get("self_test", {}).get("status", {}).get("string")}
    if n:
        d["m"] = {k: n.get(k, 0) for k in ("critical_warning", "media_errors", "available_spare",
                  "available_spare_threshold", "num_err_log_entries", "unsafe_shutdowns")}
        d["wear"] = n.get("percentage_used")
    else:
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
    if d["passed"] is False: add(90, "smart_failed")
    for name in d.get("failing", []): add(40, "attr_below", name)
    for k, base in (("5", 20), ("197", 35), ("198", 35), ("187", 25),
                    ("188", 10), ("10", 15), ("199", 5), ("media_errors", 35)):
        if m.get(k, 0) > 0: add(base, "w_" + k, m[k])
    if m.get("critical_warning"): add(60, "nvme_crit")
    if "available_spare" in m and m["available_spare"] <= m["available_spare_threshold"]:
        add(50, "spare")
    w = d["wear"]
    if w is not None and w >= 80: add(40 if w >= 100 else 20, "wear", w)
    t, limit = d["temp"], 50 if d["kind"] == "HDD" else 70
    if t and t > limit: add(10, "temp", t)
    eta = None
    if hist:
        now = time.time()
        week = next((x for ts, x in hist if ts > now - 7 * 86400), None)
        if week:
            for k in ("5", "187", "197", "198", "media_errors"):
                if m.get(k, 0) > week["m"].get(k, 0):
                    add(20, "growing", k)
        ts0, old = hist[0]
        days = (now - ts0) / 86400
        if days >= 30 and w is not None and old.get("wear") is not None and w > old["wear"]:
            eta = round((100 - w) / ((w - old["wear"]) / days))
    score = min(score, 100)
    level = "critico" if score >= 60 else "attenzione" if score >= 20 else "buono"
    return {"score": score, "level": level, "why": why, "eta_days": eta}

def scan():
    if not SMARTCTL:
        state["error"] = "e_no_smartctl"
        return
    with lock:
        try:
            seen, c = {}, db()
            for dev, typ in devices():
                j = run("-x", "-n", "standby", *(["-d", typ] if typ else []), dev)
                if "model_name" not in j and j.get("smartctl", {}).get("exit_status"):
                    j = run("-x", "-n", "standby", "-d", "sat", dev)  # bridge USB che richiedono SAT
                if "model_name" not in j:  # in standby o illeggibile: non svegliare il disco
                    asleep = not j.get("smartctl", {}).get("exit_status")
                    old = next((x for x in state["disks"].values() if x["dev"] == dev), None)
                    base = old or {"dev": dev, "serial": dev, "model": "?", "kind": "?",
                                   "size": 0, "temp": None, "hours": None, "passed": None,
                                   "m": {}, "wear": None, "test": None, "score": 0,
                                   "level": "buono" if asleep else "attenzione",
                                   "why": [] if asleep else [["unreadable"]],
                                   "eta_days": None, "temps": [], "type": typ}
                    seen[base["serial"]] = {**base, "asleep": asleep}
                    continue
                d = parse(dev, j)
                rows = c.execute("SELECT ts,data FROM h WHERE serial=? AND ts>? ORDER BY ts",
                                 (d["serial"], time.time() - 180 * 86400)).fetchall()
                hist = [(ts, json.loads(x)) for ts, x in rows]
                c.execute("INSERT INTO h VALUES(?,?,?)", (d["serial"], int(time.time()), json.dumps(d)))
                d.update(assess(d, hist), type=typ, asleep=False,
                         temps=[x["temp"] for _, x in hist[-48:]] + [d["temp"]])
                key = d["serial"] if d["serial"] not in seen else dev  # seriali duplicati (box USB)
                seen[key] = d
            c.execute("DELETE FROM h WHERE ts<?", (time.time() - 365 * 86400,))
            c.commit(); c.close()
            state.update(disks=seen, updated=int(time.time()), error_detail=None,
                         error=None if seen else "e_no_disks")
        except Exception as e:
            state.update(error="e_read_failed", error_detail=str(e))

def password():
    os.makedirs(DATA, exist_ok=True)
    p = os.path.join(DATA, "password")
    if not os.path.exists(p):
        with open(os.open(p, os.O_WRONLY | os.O_CREAT, 0o600), "w") as f:
            f.write(secrets.token_urlsafe(9))
    with open(p) as f:
        return f.read().strip()

class H(BaseHTTPRequestHandler):
    def send(self, code, body, ctype="application/json"):
        self.send_response(code)
        if code == 401: self.send_header("WWW-Authenticate", 'Basic realm="SmartGuard"')
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)
    def authed(self):
        want = "Basic " + base64.b64encode(f"admin:{PW}".encode()).decode()
        if hmac.compare_digest(self.headers.get("Authorization", "").encode(), want.encode()): return True
        self.send(401, b"Accesso richiesto", "text/plain"); return False
    def do_GET(self):
        if not self.authed(): return
        if self.path == "/":
            with open(os.path.join(HERE, "index.html"), "rb") as f: self.send(200, f.read(), "text/html")
        elif self.path == "/api/disks": self.send(200, json.dumps(state).encode())
        else: self.send(404, b"{}")
    def do_POST(self):
        if not self.authed(): return
        if self.headers.get("X-SG") != "1": return self.send(403, b"{}")  # anti CSRF
        u = urlparse(self.path); q = parse_qs(u.query)
        if u.path == "/api/scan": scan(); return self.send(200, b"{}")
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
    PW = password()
    threading.Thread(target=loop, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
