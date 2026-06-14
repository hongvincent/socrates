"""
SOCRATES synthetic security-log generator (v3).

Normal sessions are sampled from a Markov workflow automaton in which every
state has <=3 likely successors -- so a next-event model with top-3 tolerance
sees ~zero violations on normal traffic. Anomalies come in two families:

  SIGNATURE  (novel templates): sql_injection, data_exfil, persistence, priv_esc
             -> add log keys never seen in normal. Count-based detectors catch.
  BEHAVIORAL (normal templates only):
     - brute_force          : frequency anomaly (many login failures)  [count catches]
     - token_before_auth    : token issued before login (illegal order) [count MISSES]
     - access_before_token  : resources accessed before token (illegal order) [count MISSES]
             -> identical event multiset to normal; only ORDER differs, so only
                sequence models catch them.

Every anomaly carries a MITRE ATT&CK technique. Seeded & reproducible.
Output: data/raw/events.csv
"""
from __future__ import annotations
import argparse, csv, os, random
from datetime import datetime, timedelta

USERS = [f"user{i:03d}" for i in range(1, 60)] + ["svc_batch", "svc_api", "admin", "ops"]
HOSTS = [f"app-{i:02d}" for i in range(1, 9)] + ["db-01", "db-02", "edge-01"]
TABLES = ["customers", "orders", "payments", "sessions", "audit_log", "tickets"]
PATHS = ["/etc/app/config.yml", "/var/data/report.csv", "/home/user/notes.txt",
         "/srv/www/index.html", "/var/log/app.log", "/opt/app/keys.json"]
ACTIONS = ["read_report", "update_profile", "export_csv", "view_dashboard"]
SQLI = ["SELECT * FROM users WHERE name='' OR '1'='1'",
        "SELECT * FROM accounts WHERE id=1; DROP TABLE audit_log;--",
        "SELECT pwd FROM users WHERE name='admin'--",
        "UNION SELECT card_no,cvv FROM payments--"]

def rip(internal=True):
    return (f"10.0.{random.randint(0,255)}.{random.randint(1,254)}" if internal
            else f"{random.randint(11,223)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}")

# ---- Markov workflow over states; each state -> <=3 successors ----
TRANS = {
    "connect":   [("authreq", 1.0)],
    "authreq":   [("login_ok", 0.85), ("login_fail", 0.15)],
    "login_fail":[("login_ok", 0.85), ("login_fail", 0.15)],
    "login_ok":  [("token", 1.0)],
    "token":     [("query", 0.5), ("read", 0.4), ("privok", 0.1)],
    "privok":    [("query", 0.5), ("read", 0.4), ("close", 0.1)],
    "query":     [("cache", 0.5), ("read", 0.4), ("close", 0.1)],
    "cache":     [("query", 0.5), ("write", 0.4), ("close", 0.1)],
    "read":      [("write", 0.5), ("query", 0.4), ("close", 0.1)],
    "write":     [("read", 0.5), ("heartbeat", 0.4), ("close", 0.1)],
    "heartbeat": [("query", 0.6), ("read", 0.3), ("close", 0.1)],
}
def walk(start="token", max_steps=20):
    """Walk the body chain from `start` until 'close' or max_steps."""
    st = start; out = []
    for _ in range(max_steps):
        nxt = random.choices([s for s,_ in TRANS[st]], [p for _,p in TRANS[st]])[0]
        out.append(nxt)
        if nxt == "close": return out
        st = nxt
    out.append("close"); return out

def render(state, ctx):
    u, h, sid, ip = ctx["u"], ctx["h"], ctx["sid"], ctx["ip"]
    return {
        "connect":   f"Connection from {ip} established on session {sid}",
        "authreq":   f"Authentication requested for {u}",
        "login_ok":  f"User {u} login success",
        "login_fail":f"User {random.choice(USERS)} login failed invalid credentials",
        "token":     f"Session {sid} token issued for {u}",
        "query":     f"Query executed select on table {random.choice(TABLES)}",
        "cache":     f"Cache hit for key k{random.randint(1,9999)}",
        "read":      f"Resource {random.choice(PATHS)} read by {u}",
        "write":     f"Resource {random.choice(PATHS)} write by {u}",
        "heartbeat": f"Heartbeat ok from host {h}",
        "privok":    f"Privilege check passed for {u} on {random.choice(ACTIONS)}",
        "close":     f"Session {sid} closed",
    }[state]

def normal_session(sid):
    ctx = dict(u=random.choice(USERS), h=random.choice(HOSTS), sid=sid, ip=rip(True))
    states = ["connect"] + walk_from_authreq()
    return ctx, [render(s, ctx) for s in states], "normal", "normal", "-"

def walk_from_authreq():
    states = ["authreq"]
    # auth phase
    while True:
        nxt = random.choices(["login_ok","login_fail"], [0.85,0.15])[0]
        states.append(nxt)
        if nxt == "login_ok": break
    states.append("token")
    states += walk(start="token")
    return states

def attack_session(sid, scenario):
    ctx = dict(u=random.choice(USERS), h=random.choice(HOSTS), sid=sid, ip=rip(True))
    ipe = rip(False)
    base = ["connect", "authreq", "login_ok", "token"]
    if scenario == "sql_injection":   # T1190 (signature)
        msgs = [render(s, ctx) for s in base] + [f"Query executed select on table {random.choice(TABLES)}"]
        for _ in range(random.randint(2,5)):
            msgs.append(f"Malicious query detected {random.choice(SQLI)}")
            if random.random() < 0.6: msgs.append(f"WAF blocked request from {ipe}")
        msgs.append(render("close", ctx)); return ctx, msgs, "signature", scenario, "T1190"
    if scenario == "data_exfil":      # T1041 (signature)
        msgs = [render(s, ctx) for s in base]
        msgs += [f"Resource {random.choice(PATHS)} read by {ctx['u']}" for _ in range(random.randint(6,14))]
        msgs += [f"Outbound connection to {ipe} port {random.choice([4444,8080,53,443])}",
                 f"Large data transfer {random.randint(50_000_000,900_000_000)} bytes to {ipe}",
                 render("close", ctx)]
        return ctx, msgs, "signature", scenario, "T1041"
    if scenario == "persistence":     # T1053 (signature)
        msgs = [render(s, ctx) for s in base] + [
            f"Scheduled task created by {ctx['u']}",
            f"New admin account created sys_{random.randint(10,99)}", render("close", ctx)]
        return ctx, msgs, "signature", scenario, "T1053"
    if scenario == "priv_esc":        # T1068 (signature)
        msgs = [render(s, ctx) for s in base] + [
            f"Privilege check passed for {ctx['u']} on {random.choice(ACTIONS)}",
            f"Privilege escalation attempt by {ctx['u']}",
            f"Sensitive file {random.choice(PATHS)} accessed by {ctx['u']}",
            f"New admin account created bd_{random.randint(100,999)}", render("close", ctx)]
        return ctx, msgs, "signature", scenario, "T1068"
    if scenario == "brute_force":     # T1110 (behavioral: frequency)
        states = ["connect","authreq"] + ["login_fail"]*random.randint(10,25) + ["login_ok","token"]
        states += walk(start="token")
        return ctx, [render(s, ctx) for s in states], "behavioral", scenario, "T1110"
    if scenario == "token_before_auth":  # T1078 (behavioral: order; same multiset as normal)
        states = ["connect","authreq","token","login_ok"] + walk(start="token")
        return ctx, [render(s, ctx) for s in states], "behavioral", scenario, "T1078"
    if scenario == "access_before_token":# T1078 (behavioral: order)
        states = ["connect","authreq","login_ok","read","query","token"] + walk(start="token")
        return ctx, [render(s, ctx) for s in states], "behavioral", scenario, "T1078"
    raise ValueError(scenario)

SIG = ["sql_injection","data_exfil","persistence","priv_esc"]
BEH = ["brute_force","token_before_auth","access_before_token"]
SCEN = SIG + BEH

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="data/raw/events.csv")
    ap.add_argument("--normal", type=int, default=9000)
    ap.add_argument("--anomaly", type=int, default=1050)
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args(); random.seed(a.seed)
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    plan = [("normal",None)]*a.normal + [("attack", SCEN[i%len(SCEN)]) for i in range(a.anomaly)]
    random.shuffle(plan)
    t = datetime(2026,5,1); rows=[]; lid=0; n=0
    for kind, scen in plan:
        sid=f"S{n:06d}"; n+=1
        if kind=="normal": ctx,msgs,fam,sc,mitre = normal_session(sid)
        else:              ctx,msgs,fam,sc,mitre = attack_session(sid, scen)
        for m in msgs:
            t += timedelta(seconds=random.randint(1,30))
            rows.append([lid,t.isoformat(),ctx["h"],sid,
                         "normal" if fam=="normal" else "anomaly", fam, sc, mitre, m]); lid+=1
    with open(a.out,"w",newline="") as f:
        w=csv.writer(f); w.writerow(["line_id","timestamp","host","session_id","session_label","family","scenario","mitre","message"]); w.writerows(rows)
    na=sum(1 for k,_ in plan if k=="attack")
    from collections import Counter
    print(f"[generate] sessions={n} normal={n-na} anomaly={na} lines={lid}")
    print("[generate] scenarios:", dict(Counter(s for k,s in plan if k=='attack')))

if __name__=="__main__": main()
