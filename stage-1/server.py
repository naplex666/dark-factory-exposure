"""Exposure stage 1 HTTP service."""
import json
import os
import re
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

DB = os.environ.get("EXPOSURE_DB", "/data/exposure.sqlite3")
VERSION = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\Z")
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z")
IDENT = re.compile(r"[A-Za-z0-9_.:-]{1,64}\Z")
LOCK = threading.RLock()
EMPTY = {"teams": {}, "deployments": {}, "tokens": {}, "retired": [], "feed": None,
         "scanner": None, "ops": None, "releases": {}, "advisories": {}, "scans": {},
         "changes": {}, "exposures": {}, "active": {}, "plans": {}, "day": 0}


def db():
    os.makedirs(os.path.dirname(DB) or ".", exist_ok=True)
    conn = sqlite3.connect(DB, timeout=30)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("CREATE TABLE IF NOT EXISTS state (id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL)")
    conn.execute("CREATE TABLE IF NOT EXISTS retries (caller TEXT, key TEXT, path TEXT, body TEXT, status INTEGER, response TEXT, PRIMARY KEY(caller,key))")
    conn.execute("INSERT OR IGNORE INTO state VALUES (1, ?)", (json.dumps(EMPTY),))
    return conn


def state():
    with db() as c:
        return json.loads(c.execute("SELECT body FROM state WHERE id=1").fetchone()[0])


def save(s):
    with db() as c:
        c.execute("UPDATE state SET body=? WHERE id=1", (json.dumps(s, separators=(",", ":")),))


def vtuple(v):
    if not isinstance(v, str) or not VERSION.fullmatch(v):
        raise ValueError("invalid version")
    return tuple(map(int, v.split(".")))


def inside(v, ranges):
    x = vtuple(v)
    return any((r["introduced"] is None or x >= vtuple(r["introduced"])) and
               (r["fixed"] is None or x < vtuple(r["fixed"])) for r in ranges)


def error(code, status, message=None):
    return status, {"error": {"code": code, "message": message or code.replace("_", " ")}}


def integer(x, lo, hi):
    return type(x) is int and lo <= x <= hi


def keys(obj, required, optional=()):
    return isinstance(obj, dict) and set(required) <= set(obj) and set(obj) <= set(required) | set(optional)


def valid_id(x):
    return isinstance(x, str) and bool(IDENT.fullmatch(x))


def valid_name(x):
    return isinstance(x, str) and bool(NAME.fullmatch(x))


def validate_reset(b):
    if not keys(b, ("teams", "deployments", "feed_token", "scanner_token", "ops_token")):
        return False
    if not isinstance(b["teams"], list) or not isinstance(b["deployments"], list):
        return False
    s = json.loads(json.dumps(EMPTY))
    seen = set()
    for t in b["teams"]:
        if not keys(t, ("team_id", "token")) or not valid_id(t["team_id"]) or not isinstance(t["token"], str) or not t["token"] or t["team_id"] in s["teams"]:
            return False
        s["teams"][t["team_id"]] = {"token": t["token"]}
        if t["token"] in seen: return False
        seen.add(t["token"])
    for d in b["deployments"]:
        if not keys(d, ("deployment_id", "team_id", "criticality", "windows")) or not valid_id(d["deployment_id"]) or d["deployment_id"] in s["deployments"] or d["team_id"] not in s["teams"] or not integer(d["criticality"], 1, 5): return False
        w = d["windows"]
        if not isinstance(w, list) or not w or any(not integer(x, 0, 6) for x in w) or len(set(w)) != len(w): return False
        s["deployments"][d["deployment_id"]] = {"team_id": d["team_id"], "criticality": d["criticality"], "windows": w, "packages": {}, "last_scan_day": None}
    all_tokens = [b[x] for x in ("feed_token", "scanner_token", "ops_token")]
    if any(not isinstance(t, str) or not t for t in all_tokens) or len(set(all_tokens + list(seen))) != len(all_tokens) + len(seen): return False
    s["feed"], s["scanner"], s["ops"] = all_tokens
    for team, info in s["teams"].items(): s["tokens"][info["token"]] = "team:" + team
    for role, tok in zip(("feed", "scanner", "ops"), all_tokens): s["tokens"][tok] = role
    return s


def fix_days(severity): return 7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180


def exposure_snapshot(s, day):
    want = {}
    for did, d in s["deployments"].items():
        for aid, a in s["advisories"].items():
            ver = d["packages"].get(a["package"])
            if ver is not None and inside(ver, a["ranges"]): want[did + "/" + aid] = (did, aid, a["package"], ver)
    for k, (did, aid, pkg, ver) in want.items():
        current = s["active"].get(k)
        if current is None:
            n = 1 + sum(1 for e in s["exposures"].values() if e["deployment_id"] == did and e["advisory_id"] == aid)
            eid = f"{did}/{aid}/{n}"
            s["exposures"][eid] = {"deployment_id": did, "advisory_id": aid, "package": pkg, "version": ver, "opened_day": day, "fix_by": day + fix_days(s["advisories"][aid]["severity"]), "open": True}
            s["active"][k] = eid
        else: s["exposures"][current]["version"] = ver
    for k, eid in list(s["active"].items()):
        if k not in want:
            s["exposures"][eid]["open"] = False
            s["exposures"][eid]["closed_day"] = day
            del s["active"][k]


def public_advisory(a):
    return {k: a[k] for k in ("advisory_id", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day")}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *_): pass
    def send(self, status, data=None):
        raw = b"" if data is None else json.dumps(data, separators=(",", ":")).encode()
        self.send_response(status)
        if data is not None: self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        if raw: self.wfile.write(raw)
    def body(self):
        try:
            n = int(self.headers.get("Content-Length", "0"))
            if n <= 0 or n > 1_000_000: raise ValueError()
            return json.loads(self.rfile.read(n))
        except Exception: raise ValueError("malformed JSON")
    def do_GET(self): self.handle()
    def do_POST(self): self.handle()
    def handle(self):
        try:
            with LOCK:
                status, result = self.route()
                self.send(status, result)
        except (BrokenPipeError, ConnectionResetError): pass
        except Exception:
            self.send(422, {"error": {"code": "validation_failed", "message": "invalid request"}})
    def route(self):
        u = urlsplit(self.path); path = u.path; method = self.command
        if method == "GET" and path == "/health": return 200, {"status": "ok"}
        if path == "/_test/reset" and method == "POST":
            b = self.body(); s = validate_reset(b)
            if not s: return error("validation_failed", 422)
            with db() as c: c.execute("DELETE FROM retries")
            save(s); return 204, None
        if path == "/_test/import" and method == "POST":
            b = self.body()
            try:
                if not isinstance(b, dict) or b.get("format") != "exposure-stage-1" or not isinstance(b.get("state"), dict) or not isinstance(b.get("retries"), list): raise ValueError()
                s = b["state"]
                if not isinstance(s.get("deployments"), dict) or not isinstance(s.get("advisories"), dict): raise ValueError()
                with db() as c:
                    c.execute("DELETE FROM retries")
                    for r in b["retries"]: c.execute("INSERT INTO retries VALUES (?,?,?,?,?,?)", tuple(r))
                    c.execute("UPDATE state SET body=? WHERE id=1", (json.dumps(s),))
                return 204, None
            except Exception: return error("validation_failed", 422)
        if path == "/_test/export" and method == "GET":
            with db() as c: rows = c.execute("SELECT caller,key,path,body,status,response FROM retries ORDER BY caller,key").fetchall()
            return 200, {"format": "exposure-stage-1", "state": state(), "retries": rows}
        auth = self.headers.get("Authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else ""
        s = state(); caller = s["tokens"].get(token)
        if caller is None: return error("unauthenticated", 401)
        role = caller.split(":", 1)[0]
        if role == "team": role = "team"
        read = method == "GET" and (path in ("/summary", "/exposures") or path.startswith("/deployments/") or path.startswith("/advisories/"))
        allowed = ((role == "feed" and path in ("/releases", "/advisories") or role == "feed" and path.endswith("/exploited")) or
                   role == "scanner" and path.startswith("/deployments/") and path.endswith("/scans") or
                   role == "ops" or role == "team" and read)
        if not allowed: return error("forbidden", 403)
        try: b = self.body() if method == "POST" else None
        except ValueError: return error("validation_failed", 422)
        key = self.headers.get("Idempotency-Key") if method == "POST" and path in ("/releases", "/advisories", "/plans", "/tokens") or method == "POST" and (path.endswith("/exploited") or path.endswith("/scans") or path.endswith("/changes")) else None
        idem = key is not None or (method == "POST" and (path in ("/releases", "/advisories", "/plans", "/tokens") or path.endswith(("/exploited", "/scans", "/changes"))))
        if idem and (not isinstance(key, str) or not 1 <= len(key) <= 200): return error("validation_failed", 422)
        bodytext = json.dumps(b, sort_keys=True, separators=(",", ":")) if b is not None else ""
        if idem:
            with db() as c: row = c.execute("SELECT path,body,status,response FROM retries WHERE caller=? AND key=?", (caller, key)).fetchone()
            if row:
                if row[0] != path or row[1] != bodytext: return error("idempotency_key_reuse", 409)
                return row[2], json.loads(row[3]) if row[3] else None
        status, out = self.operation(s, role, caller, method, path, parse_qs(u.query), b)
        if idem:
            with db() as c: c.execute("INSERT OR IGNORE INTO retries VALUES (?,?,?,?,?,?)", (caller, key, path, bodytext, status, json.dumps(out) if out is not None else None))
        return status, out

    def operation(self, s, role, caller, method, path, q, b):
        if method == "GET" and path.startswith("/deployments/"):
            did = path.split("/")[2]; d = s["deployments"].get(did)
            if not d or role == "team" and d["team_id"] != caller[5:]: return error("not_found",404)
            return 200,{"deployment":{"deployment_id":did,"team_id":d["team_id"],"criticality":d["criticality"],"windows":d["windows"],"packages":[{"package":p,"version":v} for p,v in sorted(d["packages"].items())],"last_scan_day":d["last_scan_day"]}}
        if method == "GET" and path.startswith("/advisories/"):
            a=s["advisories"].get(path.split("/")[2]); return (200,{"advisory":public_advisory(a)}) if a else error("not_found",404)
        if method == "GET" and path == "/exposures":
            did=q.get("deployment_id",[None])[0]; after=q.get("after",[None])[0]
            try: limit=int(q.get("limit",["100"])[0])
            except ValueError: return error("validation_failed",422)
            if not integer(limit,1,500) or after is not None and (after.count("/")!=1 or not all(valid_id(x) for x in after.split("/"))): return error("validation_failed",422)
            if did is not None and (did not in s["deployments"] or role=="team" and s["deployments"][did]["team_id"]!=caller[5:]): return error("not_found",404)
            rows=[]
            for e in s["exposures"].values():
                if not e["open"] or did and e["deployment_id"]!=did or role=="team" and s["deployments"][e["deployment_id"]]["team_id"]!=caller[5:]: continue
                a=s["advisories"][e["advisory_id"]]; d=s["deployments"][e["deployment_id"]]
                row={k:e[k] for k in ("deployment_id","advisory_id","package","version","opened_day","fix_by")}; row.update(exploited=a["exploited_day"] is not None,overdue=s["day"]>e["fix_by"]); rows.append(row)
            rows.sort(key=lambda x:(x["deployment_id"],x["advisory_id"]))
            if after: rows=[x for x in rows if (x["deployment_id"],x["advisory_id"])>tuple(after.split("/"))]
            return 200,{"exposures":rows[:limit],"has_more":len(rows)>limit}
        if method=="GET" and path=="/summary":
            es=[e for e in s["exposures"].values() if e["open"]]; total=over=expl=0
            for e in es:
                a=s["advisories"][e["advisory_id"]]; d=s["deployments"][e["deployment_id"]]; late=s["day"]>e["fix_by"]; exp=a["exploited_day"] is not None and a["exploited_day"]<=s["day"]
                over+=late; expl+=exp; total+=d["criticality"]*a["severity"]*(10 if exp else 1)*(5 if late else 1)
            return 200,{"day":s["day"],"open_exposures":len(es),"overdue":over,"exploited_open":expl,"risk":total}
        return self.mutate(s,role,caller,method,path,b)

    def mutate(self, s, role, caller, method, path, b):
        if method != "POST" or not isinstance(b, dict): return error("not_found",404)
        # Resolve and validate paths before inspecting the current day or mutable state.
        parts=path.strip("/").split("/")
        op=parts[0]
        if op=="releases" and len(parts)==1:
            if not keys(b,("package","version","day")) or not valid_name(b["package"]) or not integer(b["day"],0,2**63-1): return error("validation_failed",422)
            try: vtuple(b["version"])
            except (ValueError,TypeError): return error("validation_failed",422)
            action="release"
        elif op=="advisories" and len(parts)==1:
            if not keys(b,("advisory_id","package","ranges","severity","likelihood","day")) or not valid_id(b["advisory_id"]) or not valid_name(b["package"]) or not integer(b["severity"],0,100) or not integer(b["likelihood"],0,1000) or not integer(b["day"],0,2**63-1) or not isinstance(b["ranges"],list) or not 1<=len(b["ranges"])<=10: return error("validation_failed",422)
            try:
                for r in b["ranges"]:
                    if not keys(r,("introduced","fixed")): raise ValueError()
                    if r["introduced"] is not None: vtuple(r["introduced"])
                    if r["fixed"] is not None: vtuple(r["fixed"])
                    if r["introduced"] is not None and r["fixed"] is not None and vtuple(r["introduced"])>=vtuple(r["fixed"]): raise ValueError()
            except (ValueError,TypeError): return error("validation_failed",422)
            action="advisory"
        elif op=="advisories" and len(parts)==3 and parts[2]=="exploited":
            if not valid_id(parts[1]) or not keys(b,("day",)) or not integer(b["day"],0,2**63-1): return error("validation_failed",422)
            action="exploited"
        elif op=="deployments" and len(parts)==3 and parts[2]=="scans":
            if not valid_id(parts[1]) or not keys(b,("day","packages")) or not integer(b["day"],0,2**63-1) or not isinstance(b["packages"],list): return error("validation_failed",422)
            seen=set()
            for p in b["packages"]:
                if not keys(p,("package","version")) or not valid_name(p["package"]) or p["package"] in seen: return error("validation_failed",422)
                seen.add(p["package"])
                try: vtuple(p["version"])
                except (ValueError,TypeError): return error("validation_failed",422)
            action="scan"
        elif op=="deployments" and len(parts)==3 and parts[2]=="changes":
            if not valid_id(parts[1]) or not keys(b,("day",),("criticality","windows")) or not integer(b.get("day"),0,2**63-1) or not ("criticality" in b or "windows" in b): return error("validation_failed",422)
            if "criticality" in b and not integer(b["criticality"],1,5): return error("validation_failed",422)
            if "windows" in b and (not isinstance(b["windows"],list) or not b["windows"] or any(not integer(x,0,6) for x in b["windows"]) or len(set(b["windows"]))!=len(b["windows"])): return error("validation_failed",422)
            action="change"
        elif op=="tokens" and len(parts)==1:
            if not keys(b,("token","day"),("role","feed","scanner","team_id")) or not isinstance(b["token"],str) or not b["token"] or not integer(b["day"],0,2**63-1): return error("validation_failed",422)
            choices=[x for x in ("role","feed","scanner") if x in b]
            if len(choices)+("team_id" in b)!=1: return error("validation_failed",422)
            if "role" in b and b["role"] not in ("feed","scanner"): return error("validation_failed",422)
            if "team_id" in b and not valid_id(b["team_id"]): return error("validation_failed",422)
            action="token"
        elif op=="plans" and len(parts)==1:
            if not keys(b,("day","slots")) or not integer(b["day"],0,2**63-1) or not integer(b["slots"],0,1000): return error("validation_failed",422)
            action="plan"
        else: return error("not_found",404)
        day=b["day"]
        if day<s["day"]: return error("stale_time",409)
        if action=="release":
            if (b["package"],b["version"]) in [tuple(x) for x in s["releases"].get(b["package"],[])]: return error("already_released",409)
            s["releases"].setdefault(b["package"],[]).append([b["version"],day]); s["releases"][b["package"]].sort(key=lambda x:vtuple(x[0]))
            out={"release":{"package":b["package"],"version":b["version"],"day":day}}; status=201
        elif action=="advisory":
            aid=b["advisory_id"]
            if aid in s["advisories"]: return error("already_exists",409)
            s["advisories"][aid]={"advisory_id":aid,"package":b["package"],"ranges":b["ranges"],"severity":b["severity"],"likelihood":b["likelihood"],"published_day":day,"exploited_day":None}
            exposure_snapshot(s,day); out={"advisory":public_advisory(s["advisories"][aid])}; status=201
        elif action=="exploited":
            aid=parts[1]
            if aid not in s["advisories"]: return error("not_found",404)
            a=s["advisories"][aid]
            if a["exploited_day"] is not None: return error("already_exploited",409)
            a["exploited_day"]=day; out={"advisory":public_advisory(a)}; status=200
        elif action=="scan":
            did=parts[1]
            if did not in s["deployments"]: return error("not_found",404)
            for p in b["packages"]:
                if p["package"] not in s["releases"] or not any(x[0]==p["version"] and x[1]<=day for x in s["releases"][p["package"]]): return error("unknown_release",409)
            d=s["deployments"][did]; d["packages"]={p["package"]:p["version"] for p in b["packages"]}; d["last_scan_day"]=day
            s["scans"].setdefault(did,[]).append({"day":day,"packages":d["packages"].copy()}); exposure_snapshot(s,day)
            out={"deployment":{"deployment_id":did,"team_id":d["team_id"],"criticality":d["criticality"],"windows":d["windows"],"packages":[{"package":p,"version":v} for p,v in sorted(d["packages"].items())],"last_scan_day":day}}; status=200
        elif action=="change":
            did=parts[1]
            if did not in s["deployments"]: return error("not_found",404)
            d=s["deployments"][did]
            if "criticality" in b: d["criticality"]=b["criticality"]
            if "windows" in b: d["windows"]=b["windows"]
            s["changes"].setdefault(did,[]).append({k:b[k] for k in b if k!="day"}|{"day":day})
            out={"deployment":{"deployment_id":did,"team_id":d["team_id"],"criticality":d["criticality"],"windows":d["windows"],"packages":[{"package":p,"version":v} for p,v in sorted(d["packages"].items())],"last_scan_day":d["last_scan_day"]}}; status=200
        elif action=="token":
            if "team_id" in b:
                target="team:"+b["team_id"]
                if b["team_id"] not in s["teams"]: return error("not_found",404)
            else: target=b.get("role") or ("feed" if "feed" in b else "scanner")
            if b["token"] in s["tokens"] or b["token"] in s["retired"]: return error("token_taken",409)
            old=next((t for t,r in s["tokens"].items() if r==target),None)
            if old: del s["tokens"][old]; s["retired"].append(old)
            s["tokens"][b["token"]]=target
            if target.startswith("team:"): s["teams"][target[5:]]["token"]=b["token"]
            else: s[target]=b["token"]
            out={"token":{"team_id":target[5:] if target.startswith("team:") else target,"day":day}}; status=200
        else:
            if day in s["plans"]: return error("already_planned",409)
            outplan=self.make_plan(s,day,b["slots"]); s["plans"][day]=outplan; status=201; out={"plan":outplan}
        s["day"]=max(s["day"],day)
        save(s)
        return status,out

    def make_plan(self,s,day,slots):
        upgrades=[]; used=set(); releases=s["releases"]
        while len(upgrades)<slots:
            options=[]
            for eid,e in s["exposures"].items():
                if not e["open"]: continue
                did,pkg,aid=e["deployment_id"],e["package"],e["advisory_id"]; d=s["deployments"][did]; a=s["advisories"][aid]
                if day%7 not in d["windows"] or (did,pkg) in used: continue
                newer=[v for v,pub in releases.get(pkg,[]) if pub<=day and vtuple(v)>vtuple(d["packages"].get(pkg,"0.0.0")) and not inside(v,a["ranges"])]
                if newer:
                    late=day>e["fix_by"]; exp=a["exploited_day"] is not None and a["exploited_day"]<=day
                    score=d["criticality"]*a["severity"]*(10 if exp else 1)*(5 if late else 1)
                    options.append(( -score,did,aid,pkg,sorted(newer,key=vtuple)[0]))
            if not options: break
            _,did,aid,pkg,version=min(options)
            upgrades.append({"deployment_id":did,"package":pkg,"version":version}); used.add((did,pkg))
            # A plan is a recommendation; only a later scanner report changes the fleet.
        return {"day":day,"slots":slots,"upgrades":upgrades}


def main():
    with db(): pass
    host=ThreadingHTTPServer(("0.0.0.0",int(os.environ.get("PORT","8080"))),Handler)
    host.daemon_threads=True
    host.serve_forever()


if __name__=="__main__": main()

