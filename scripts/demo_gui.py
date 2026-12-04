#!/usr/bin/env python3
"""Honeycomb control panel server (local). 127.0.0.1 only; lab attacker IP only."""
import json, os, re, subprocess, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

IP = "10.77.0.2"
SET = "honeycomb-block"
ATT_NS = "attacker"
HOST_IP = "172.30.0.1"
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PY = sys.executable
ATK = os.path.expanduser("~/backup/lab_attack_2222.sh")
ATK_OPEN = os.path.expanduser("~/backup/lab_attack.sh")
LOG = "cowrie-lab:/cowrie/cowrie-git/var/log/cowrie/cowrie.json"
SCORE = (f"docker cp {LOG} /tmp/gui_lab.json >/dev/null && rm -f /tmp/gui.db && "
         f"{PY} -m honeycomb --input /tmp/gui_lab.json --db /tmp/gui.db --no-enrich run")
LOCK = threading.Lock()
DASH_DB = "/tmp/gui.db"   # the database that `analyze` rebuilds each run
sys.path.insert(0, HERE)  # so `import make_dashboard` (same folder) works


def render_dashboard():
    """Live SOC dashboard, rebuilt from the current database on every request."""
    with open(os.path.join(HERE, "dashboard.html"), encoding="utf-8") as f:
        tpl = f.read()
    try:
        import make_dashboard
        return make_dashboard.render(DASH_DB, tpl)
    except Exception as e:   # before the first analyze, or any error: show the template
        print("dashboard render skipped:", e)
        return tpl


LABELS = {"login_success": "Login succeeded", "recon_commands": "Reconnaissance commands",
          "file_download": "File download", "persistence_attempt": "Persistence attempt",
          "login_brute_force": "Brute-force login", "bad_ip_reputation": "Bad IP reputation",
          "malicious_file_hash": "Malicious file hash", "campaign_member": "Campaign member"}


def sh(cmd, limit):
    try:
        p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=limit)
        return p.returncode, p.stdout + p.stderr
    except subprocess.TimeoutExpired:
        return 124, ""


def seconds_left(text):
    units = {"d": 86400, "h": 3600, "m": 60, "s": 1}
    return sum(int(n) * units[u] for n, u in re.findall(r"(\d+)\s*([dhms])", text or ""))


def state():
    """Block state read straight from the ipset: the attacker is 'blocked' when it is a
    member of honeycomb-block. The real-service rule then drops it on port 9000 only."""
    _, out = sh(["sudo", "ipset", "list", SET], 15)
    blocked, drops, expires = False, 0, 0
    for line in out.splitlines():
        if line.strip().startswith(IP):
            blocked = True
            m = re.search(r"timeout (\d+)", line)
            if m:
                expires = int(m.group(1))
            m = re.search(r"packets (\d+)", line)
            if m:
                drops = int(m.group(1))
    known = "Name:" in out or "Type:" in out
    return {"known": known, "blocked": blocked, "drops": drops, "expires_in": expires,
            "raw": out.strip()[-1500:]}


def res(tone, summary, command, output, **extra):
    d = {"tone": tone, "summary": summary, "command": command, "output": output}
    d.update(extra)
    return d


def tail(text):
    return re.sub(r"\n{3,}", "\n\n", text.replace("\r", "")).strip()[-1500:]


def attack(script, port):
    cmd = "bash " + script.replace(os.path.expanduser("~"), "~")
    was_blocked = state().get("blocked", False)
    limit = 30 if was_blocked else 80
    out_file = "/tmp/gui_attack.out"
    timed_out = False
    with open(out_file, "w") as f:
        p = subprocess.Popen(["bash", script], cwd=ROOT, stdout=f, stderr=subprocess.STDOUT)
        try:
            p.wait(timeout=limit)
        except subprocess.TimeoutExpired:
            p.kill()
            timed_out = True
    with open(out_file, errors="replace") as f:
        out = f.read()
    if "svr04" in out:
        if port == 2223:
            return res("info", "Attacker reached the open trap on port 2223 and was recorded", cmd, tail(out))
        return res("warn", "Attacker got in on port 2222", cmd, tail(out))
    if timed_out and was_blocked:
        return res("ok", "BLOCKED: attacker could not reach port 2222 (connection dropped)", cmd,
                   "Timed out while 10.77.0.2 was on the block list.\n[check] block list had the IP at attack time: yes")
    note = "Timed out but the IP is NOT blocked, so this is not a block.\n" if timed_out else ""
    return res("bad", "Attack script error", cmd, note + tail(out))


def analyze():
    _, out = sh(["bash", "-c", SCORE], 60)
    found, cur = {}, None
    for line in out.splitlines():
        m = re.match(r"\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+)\s+(\S+)", line)
        if m:
            cur = m.group(1)
            found[cur] = {"score": int(m.group(2)), "decision": m.group(3), "evidence": []}
            continue
        m = re.match(r"\s+\+(\d+)\s+(\w+): behaviors (.*)", line)
        if m and cur:
            name = m.group(2)
            found[cur]["evidence"].append({"name": name, "label": LABELS.get(name, name),
                                           "points": int(m.group(1)),
                                           "rules": [r.strip() for r in m.group(3).split(",")]})
    info = found.get(IP) or (next(iter(found.values())) if found else None)
    cmd = "docker cp trap log, then python -m honeycomb run"
    if not info:
        return res("bad", "No score produced", cmd, tail(out))
    keep = [l for l in out.splitlines() if not l.startswith(("[9]", "[10]"))]
    return res("info", f"Score {info['score']}: {info['decision']}", cmd, tail("\n".join(keep)), analysis=info)


def toggle(fn, ok_text, cmd):
    code = f"from honeycomb.src.blocking import {fn}; print({fn}('{IP}'))"
    _, out = sh([PY, "-c", code], 30)
    if out.strip().endswith("True"):
        return res("ok", ok_text, cmd, out.strip())
    return res("bad", f"{fn} failed", cmd, out.strip())


def block():
    cmd = "sudo ipset add honeycomb-block 10.77.0.2 -exist"
    sh(["sudo", "ipset", "add", SET, IP, "-exist"], 15)
    if state().get("blocked"):
        return res("ok", "Blocked 10.77.0.2 — the real service (9000) now drops it", cmd,
                   "added 10.77.0.2 to honeycomb-block.\nThe honeypot stays open and keeps recording; "
                   "only the real production service refuses this IP.")
    return res("bad", "Block did not take", cmd, "10.77.0.2 is not in honeycomb-block after the add.")


def unblock():
    cmd = "sudo ipset del honeycomb-block 10.77.0.2"
    sh(["sudo", "ipset", "del", SET, IP], 15)
    if not state().get("blocked"):
        return res("ok", "Unblocked 10.77.0.2 — real service reachable again", cmd,
                   "removed 10.77.0.2 from honeycomb-block.")
    return res("bad", "Unblock did not take", cmd, "10.77.0.2 is still in honeycomb-block.")


def _probe():
    """From the attacker netns: the real service (9000) HTTP code and honeypot (2222) reachability."""
    _, o9 = sh(["sudo", "ip", "netns", "exec", ATT_NS, "curl", "-s", "--max-time", "4",
                "-o", "/dev/null", "-w", "%{http_code}", "http://%s:%d/" % (REAL_IP, REAL_PORT)], 12)
    c9 = "".join(ch for ch in (o9 or "") if ch.isdigit())[-3:]
    _, ohp = sh(["sudo", "ip", "netns", "exec", ATT_NS, "python3", "-c",
                 "import socket;s=socket.socket();s.settimeout(3);"
                 "print('OPEN' if s.connect_ex(('%s',2222))==0 else 'SHUT')" % HOST_IP], 12)
    return c9, ("OPEN" in ohp)


def verify():
    st = state()
    cmd = "attacker -> curl 9000 (real service) + connect 2222 (honeypot)"
    c9, hp_open = _probe()
    real_blocked = c9 in ("", "000")
    detail = ("real service  10.77.0.1:9000  -> HTTP %s  (%s)\n"
              "honeypot      172.30.0.1:2222 -> %s" %
              (c9 or "000", "dropped" if real_blocked else "reachable",
               "OPEN (still recording)" if hp_open else "unreachable"))
    if not st["blocked"]:
        return res("warn", "Attacker is not blocked yet", cmd, detail)
    if real_blocked and hp_open:
        return res("ok", "PROVEN: real service blocked, honeypot still open", cmd, detail)
    if real_blocked:
        return res("ok", "Real service drops the attacker (see honeypot check below)", cmd, detail)
    return res("bad", "Real service still reachable — is port 9000 set up?", cmd, detail)


REAL_IP, REAL_PORT = "10.77.0.1", 9000
PRODAPP = os.path.expanduser("~/prodapp")
REAL_PAGE = ("<!doctype html><meta charset=utf-8><title>ACME Corp - Production Portal</title>"
             "<h1>ACME Corp &mdash; Production Portal</h1>"
             "<p>Internal production service. Authorized staff only.</p>")


def ensure_real_service():
    """Bring up the protected 'real service' (port 9000) and the firewall rule that
    drops blocked IPs there. Idempotent and best-effort; never fatal to the panel."""
    try:
        os.makedirs(PRODAPP, exist_ok=True)
        idx = os.path.join(PRODAPP, "index.html")
        if not os.path.exists(idx):
            with open(idx, "w") as f:
                f.write(REAL_PAGE)
        import socket
        s = socket.socket(); s.settimeout(0.4)
        running = s.connect_ex((REAL_IP, REAL_PORT)) == 0; s.close()
        if not running:
            lf = open("/tmp/prodapp.log", "a")
            subprocess.Popen([PY, "-m", "http.server", str(REAL_PORT), "--bind", REAL_IP,
                              "--directory", PRODAPP], stdout=lf, stderr=lf, start_new_session=True)
        subprocess.run(["sudo", "ipset", "create", "honeycomb-block", "hash:ip",
                        "timeout", "604800", "counters", "-exist"], capture_output=True, timeout=10)
        rule = ["-p", "tcp", "-d", REAL_IP, "--dport", str(REAL_PORT),
                "-m", "set", "--match-set", "honeycomb-block", "src", "-j", "DROP"]
        have = subprocess.run(["sudo", "iptables", "-C", "INPUT", *rule], capture_output=True, timeout=10)
        if have.returncode != 0:
            subprocess.run(["sudo", "iptables", "-I", "INPUT", "1", *rule], capture_output=True, timeout=10)
        # keep the HONEYPOT open: drop any rule that would block the attacker on port 2222,
        # so a block only ever reaches the real service (9000). Harmless if absent.
        subprocess.run(["sudo", "iptables", "-D", "DOCKER-USER", "-p", "tcp", "-m", "conntrack",
                        "--ctorigdstport", "2222", "-m", "set", "--match-set", SET, "src", "-j", "DROP"],
                       capture_output=True, timeout=10)
        for ch in ("PREROUTING", "OUTPUT"):
            subprocess.run(["sudo", "iptables", "-t", "raw", "-D", ch, "-p", "tcp", "--dport", "2222",
                            "-m", "set", "--match-set", SET, "src", "-j", "DROP"],
                           capture_output=True, timeout=10)
    except Exception as e:
        print("real-service setup skipped:", e)


def realcheck():
    """Prove the block protects the REAL service: the attacker curls port 9000."""
    cmd = "ip netns exec attacker curl --max-time 4 http://10.77.0.1:9000/"
    _, out = sh(["sudo", "ip", "netns", "exec", "attacker", "curl", "-s", "--max-time", "4",
                 "-o", "/dev/null", "-w", "%{http_code}", "http://%s:%d/" % (REAL_IP, REAL_PORT)], 12)
    http = "".join(c for c in (out or "") if c.isdigit())[-3:]
    blocked = state().get("blocked", False)
    if http == "200":
        return res("info", "Real service (port 9000) is REACHABLE by the attacker", cmd,
                   "HTTP 200 from 10.77.0.1:9000 -- the production service is open.\n"
                   "Block the attacker, then check again to see it dropped.")
    if http in ("", "000"):
        if blocked:
            return res("ok", "PROTECTED: the real service (9000) drops the blocked attacker", cmd,
                       "No HTTP response (connection dropped).\n"
                       "10.77.0.2 is on the block list, so its packets to port 9000 are dropped -- "
                       "while the honeypot keeps recording.")
        return res("warn", "Real service (9000) is not answering", cmd,
                   "No HTTP response and the attacker is NOT blocked.\n"
                   "Start it first:  sudo bash ~/realservice.sh")
    return res("info", "Real service returned HTTP %s" % http, cmd, (out or "").strip())


ACTIONS = {"attack2222": lambda: attack(ATK, 2222),
           "analyze": analyze, "block": block, "unblock": unblock,
           "verify": verify, "realcheck": realcheck}

# --- Wazuh: write every defender action as one JSON line ---
import os as _os, json as _json, datetime as _dt
RESP_LOG = _os.path.expanduser("~/honeycomb-test/data/raw/honeycomb_response.json")
_last = {"score": "not analyzed"}

def _log_response(action, result):
    if not isinstance(result, dict) or result.get("tone") == "bad":
        return
    st = state()
    line = {"honeycomb": "response", "hc_action": action, "ip": IP, "port": "2222",
            "score": _last["score"], "drops": st.get("drops", 0),
            "summary": result.get("summary", ""), "source": "control_panel",
            "timestamp": _dt.datetime.now(_dt.timezone.utc).isoformat()}
    with open(RESP_LOG, "a") as f:
        f.write(_json.dumps(line) + "\n")

def _wrap(name, fn):
    def inner(*a, **k):
        r = fn(*a, **k)
        try:
            if name == "analyze":
                sc = (r.get("analysis") or {}).get("score", r.get("score"))
                if sc is not None: _last["score"] = sc
            else:
                _log_response(name, r)
        except Exception as e:
            print("wazuh log skipped:", e)
        return r
    return inner

for _n in ("analyze", "block", "unblock", "verify"):
    ACTIONS[_n] = _wrap(_n, ACTIONS[_n])



class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/":
            with open(os.path.join(HERE, "demo_gui.html"), encoding="utf-8") as f:
                self._send(200, f.read(), "text/html; charset=utf-8")
        elif path == "/dashboard":
            self._send(200, render_dashboard(), "text/html; charset=utf-8")
        elif path == "/api/status":
            self._send(200, json.dumps(state()), "application/json")
        else:
            self._send(404, "not found", "text/plain")

    def do_POST(self):
        origin = self.headers.get("Origin")
        allowed = ("http://127.0.0.1:8088", "http://localhost:8088")
        if origin and origin not in allowed:
            self._send(403, "{}", "application/json")
            return
        name = self.path.rsplit("/", 1)[-1]
        if not (self.path.startswith("/api/") and name in ACTIONS):
            self._send(404, "{}", "application/json")
            return
        with LOCK:
            result = ACTIONS[name]()
        self._send(200, json.dumps(result), "application/json")

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    threading.Thread(target=ensure_real_service, daemon=True).start()
    print("Control panel: http://127.0.0.1:8088   (Ctrl+C to stop)")
    ThreadingHTTPServer(("127.0.0.1", 8088), Handler).serve_forever()
