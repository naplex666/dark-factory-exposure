"""A self-contained HTTP implementation of the Exposure stage-1 contract."""
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

DB_PATH = os.environ.get("EXPOSURE_DB", "/data/exposure.sqlite3")
PORT = int(os.environ.get("PORT", "8080"))
VERSION_RE = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\Z")
PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z")
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}\Z")
GUARD = threading.RLock()


def fresh_state():
    return {"teams": {}, "deployments": {}, "tokens": {}, "retired": [],
            "feed": None, "scanner": None, "ops": None, "releases": {},
            "advisories": {}, "scans": {}, "changes": {}, "exposures": {},
            "active": {}, "plans": {}, "day": 0}


def connect():
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    c = sqlite3.connect(DB_PATH, timeout=30, isolation_level=None)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA synchronous=FULL")
    c.execute("CREATE TABLE IF NOT EXISTS main_state (singleton INTEGER PRIMARY KEY CHECK(singleton=1), value TEXT NOT NULL)")
    c.execute("CREATE TABLE IF NOT EXISTS idempotency (caller TEXT NOT NULL, key TEXT NOT NULL, path TEXT NOT NULL, request TEXT NOT NULL, status INTEGER NOT NULL, response TEXT, PRIMARY KEY(caller,key))")
    c.execute("CREATE TABLE IF NOT EXISTS instance_key (singleton INTEGER PRIMARY KEY CHECK(singleton=1), value TEXT NOT NULL)")
    c.execute("INSERT OR IGNORE INTO main_state VALUES (1,?)", (compact(fresh_state()),))
    c.execute("INSERT OR IGNORE INTO instance_key VALUES (1,?)", (secrets.token_hex(32),))
    return c


def compact(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def version_tuple(value):
    if not isinstance(value, str) or not VERSION_RE.fullmatch(value):
        raise ValueError("version")
    return tuple(int(part) for part in value.split("."))


def in_ranges(version, ranges):
    current = version_tuple(version)
    return any((r["introduced"] is None or current >= version_tuple(r["introduced"]))
               and (r["fixed"] is None or current < version_tuple(r["fixed"]))
               for r in ranges)


def is_int(value, low, high):
    return type(value) is int and low <= value <= high


def is_day(value):
    return type(value) is int and value >= 0


def is_id(value):
    return isinstance(value, str) and bool(ID_RE.fullmatch(value))


def is_package(value):
    return isinstance(value, str) and bool(PACKAGE_RE.fullmatch(value))


def exact(obj, required, optional=()):
    return (isinstance(obj, dict) and set(required) <= set(obj)
            and set(obj) <= set(required) | set(optional))


def failure(code, status, message=None):
    return status, {"error": {"code": code,
                               "message": message or code.replace("_", " ")}}


def build_reset(body):
    if not exact(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token")):
        return None
    if not isinstance(body["teams"], list) or not isinstance(body["deployments"], list):
        return None
    result = fresh_state()
    tokens = set()
    ids = set()
    for team in body["teams"]:
        if (not exact(team, ("team_id", "token")) or not is_id(team["team_id"])
                or not isinstance(team["token"], str) or not team["token"]
                or team["team_id"] in ids or team["token"] in tokens):
            return None
        result["teams"][team["team_id"]] = {"token": team["token"]}
        ids.add(team["team_id"])
        tokens.add(team["token"])
    for dep in body["deployments"]:
        if (not exact(dep, ("deployment_id", "team_id", "criticality", "windows"))
                or not is_id(dep["deployment_id"])
                or dep["deployment_id"] in ids
                or not is_id(dep["team_id"]) or dep["team_id"] not in result["teams"]
                or not is_int(dep["criticality"], 1, 5)):
            return None
        windows = dep["windows"]
        if (not isinstance(windows, list) or not windows
                or any(not is_int(x, 0, 6) for x in windows)
                or len(set(windows)) != len(windows)):
            return None
        result["deployments"][dep["deployment_id"]] = {
            "team_id": dep["team_id"], "criticality": dep["criticality"],
            "windows": windows, "packages": {}, "last_scan_day": None}
        ids.add(dep["deployment_id"])
    for role in ("feed", "scanner", "ops"):
        token = body[role + "_token"]
        if not isinstance(token, str) or not token or token in tokens:
            return None
        tokens.add(token)
        result[role] = token
        result["tokens"][token] = role
    for team_id, team in result["teams"].items():
        result["tokens"][team["token"]] = "team:" + team_id
    return result


def public_deployment(dep_id, dep):
    return {"deployment_id": dep_id, "team_id": dep["team_id"],
            "criticality": dep["criticality"], "windows": dep["windows"],
            "packages": [{"package": p, "version": dep["packages"][p]}
                         for p in sorted(dep["packages"])],
            "last_scan_day": dep["last_scan_day"]}


def public_advisory(advisory):
    names = ("advisory_id", "package", "ranges", "severity", "likelihood",
             "published_day", "exploited_day")
    return {name: advisory[name] for name in names}


def due_offset(severity):
    if severity >= 90: return 7
    if severity >= 70: return 30
    if severity >= 40: return 90
    return 180


def refresh_exposures(state, day):
    current = {}
    for dep_id, dep in state["deployments"].items():
        for advisory_id, advisory in state["advisories"].items():
            version = dep["packages"].get(advisory["package"])
            if version is not None and in_ranges(version, advisory["ranges"]):
                current[dep_id + "/" + advisory_id] = (dep_id, advisory_id, version)
    for pair, (dep_id, advisory_id, version) in current.items():
        exposure_id = state["active"].get(pair)
        if exposure_id is None:
            count = 1 + sum(1 for item in state["exposures"].values()
                            if item["deployment_id"] == dep_id
                            and item["advisory_id"] == advisory_id)
            exposure_id = pair + "/" + str(count)
            advisory = state["advisories"][advisory_id]
            state["exposures"][exposure_id] = {
                "deployment_id": dep_id, "advisory_id": advisory_id,
                "package": advisory["package"], "version": version,
                "opened_day": day, "fix_by": day + due_offset(advisory["severity"]),
                "closed_day": None}
            state["active"][pair] = exposure_id
        else:
            state["exposures"][exposure_id]["version"] = version
    for pair, exposure_id in list(state["active"].items()):
        if pair not in current:
            state["exposures"][exposure_id]["closed_day"] = day
            del state["active"][pair]


def check_body(action, path, body):
    """Return None when shape and scalar values are valid; never consult live state."""
    if not isinstance(body, dict): return False
    if action == "release":
        if not exact(body, ("package", "version", "day")) or not is_package(body["package"]) or not is_day(body["day"]): return False
        try: version_tuple(body["version"])
        except (ValueError, TypeError): return False
        return True
    if action == "advisory":
        if (not exact(body, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"))
                or not is_id(body["advisory_id"]) or not is_package(body["package"])
                or not is_int(body["severity"], 0, 100) or not is_int(body["likelihood"], 0, 1000)
                or not is_day(body["day"]) or not isinstance(body["ranges"], list)
                or not 1 <= len(body["ranges"]) <= 10): return False
        try:
            for item in body["ranges"]:
                if not exact(item, ("introduced", "fixed")): return False
                low, high = item["introduced"], item["fixed"]
                if low is not None: version_tuple(low)
                if high is not None: version_tuple(high)
                if low is not None and high is not None and version_tuple(low) >= version_tuple(high): return False
        except (ValueError, TypeError): return False
        return True
    if action in ("exploited", "plan"):
        expected = ("day",) if action == "exploited" else ("day", "slots")
        return (exact(body, expected) and is_day(body["day"])
                and (action != "plan" or is_int(body["slots"], 0, 1000)))
    if action == "scan":
        if not exact(body, ("day", "packages")) or not is_day(body["day"]) or not isinstance(body["packages"], list) or len(body["packages"]) > 30: return False
        seen = set()
        try:
            for item in body["packages"]:
                if not exact(item, ("package", "version")) or not is_package(item["package"]) or item["package"] in seen: return False
                version_tuple(item["version"]); seen.add(item["package"])
        except (ValueError, TypeError): return False
        return True
    if action == "change":
        if not exact(body, ("day",), ("criticality", "windows")) or not is_day(body.get("day")) or not ("criticality" in body or "windows" in body): return False
        if "criticality" in body and not is_int(body["criticality"], 1, 5): return False
        if "windows" in body:
            windows = body["windows"]
            if not isinstance(windows, list) or not windows or any(not is_int(x, 0, 6) for x in windows) or len(set(windows)) != len(windows): return False
        return True
    if action == "token":
        if not exact(body, ("token", "day"), ("role", "feed", "scanner", "team_id")) or not isinstance(body["token"], str) or not body["token"] or not is_day(body["day"]): return False
        destinations = int("role" in body) + int("feed" in body) + int("scanner" in body) + int("team_id" in body)
        if destinations != 1: return False
        if "role" in body and body["role"] not in ("feed", "scanner"): return False
        if "feed" in body and body["feed"] not in (True, "feed"): return False
        if "scanner" in body and body["scanner"] not in (True, "scanner"): return False
        if "team_id" in body and not is_id(body["team_id"]): return False
        return True
    return False


class Service:
    def __init__(self, conn): self.conn = conn

    def reply(self, status, payload=None): return status, payload

    def request(self, method, path, query, headers, raw_body):
        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        try:
            if path == "/health" and method == "GET":
                c.execute("COMMIT"); return 200, {"status": "ok"}
            if path.startswith("/_test/"):
                result = self.test_route(method, path, raw_body)
                c.execute("COMMIT"); return result
            state = json.loads(c.execute("SELECT value FROM main_state WHERE singleton=1").fetchone()[0])
            token_header = headers.get("Authorization", "")
            token = token_header[7:] if token_header.startswith("Bearer ") else ""
            caller = state["tokens"].get(token)
            if caller is None:
                c.execute("COMMIT"); return failure("unauthenticated", 401)
            role = caller.split(":", 1)[0]
            shape = self.route_shape(method, path)
            if shape is None:
                c.execute("COMMIT"); return failure("not_found", 404)
            action, path_id = shape
            if not self.allowed(role, action):
                c.execute("COMMIT"); return failure("forbidden", 403)
            # Path identifiers and ownership are checked before parsing the body.
            path_error = self.path_state_error(state, role, caller, action, path_id)
            if path_error:
                c.execute("COMMIT"); return path_error
            body = None
            if method == "POST":
                try:
                    if len(raw_body) == 0 or len(raw_body) > 2_000_000: raise ValueError()
                    body = json.loads(raw_body)
                except (ValueError, json.JSONDecodeError):
                    c.execute("COMMIT"); return failure("validation_failed", 422)
                if not check_body(action, path, body):
                    c.execute("COMMIT"); return failure("validation_failed", 422)
            idem = method == "POST" and action in {"release", "advisory", "exploited", "scan", "change", "token", "plan"}
            key = headers.get("Idempotency-Key", "") if idem else ""
            if idem and not 1 <= len(key) <= 200:
                c.execute("COMMIT"); return failure("validation_failed", 422)
            request = compact(body)
            if idem:
                saved = c.execute("SELECT path,request,status,response FROM idempotency WHERE caller=? AND key=?", (caller, key)).fetchone()
                if saved:
                    c.execute("COMMIT")
                    if saved[0] != path or saved[1] != request: return failure("idempotency_key_reuse", 409)
                    return saved[2], json.loads(saved[3]) if saved[3] is not None else None
            if body is not None and body.get("day", 0) < state["day"]:
                result = failure("stale_time", 409)
            else:
                result = self.apply(state, action, path_id, body, query, role, caller)
            status, payload = result
            if status in (200, 201) and body is not None and "day" in body:
                state["day"] = max(state["day"], body["day"])
                c.execute("UPDATE main_state SET value=? WHERE singleton=1", (compact(state),))
            if idem:
                c.execute("INSERT INTO idempotency VALUES (?,?,?,?,?,?)", (caller, key, path, request, status, compact(payload) if payload is not None else None))
            c.execute("COMMIT")
            return result
        except BaseException:
            try: c.execute("ROLLBACK")
            except sqlite3.Error: pass
            raise

    def route_shape(self, method, path):
        parts = path.split("/")
        if method == "POST" and path == "/releases": return "release", None
        if method == "POST" and path == "/advisories": return "advisory", None
        if method == "POST" and len(parts) == 4 and parts[1] == "advisories" and parts[3] == "exploited": return "exploited", parts[2]
        if method == "GET" and len(parts) == 3 and parts[1] == "advisories": return "read_advisory", parts[2]
        if method == "POST" and len(parts) == 4 and parts[1] == "deployments" and parts[3] == "scans": return "scan", parts[2]
        if method == "POST" and len(parts) == 4 and parts[1] == "deployments" and parts[3] == "changes": return "change", parts[2]
        if method == "GET" and len(parts) == 3 and parts[1] == "deployments": return "read_deployment", parts[2]
        if method == "POST" and path == "/tokens": return "token", None
        if method == "POST" and path == "/plans": return "plan", None
        if method == "GET" and path == "/exposures": return "read_exposures", None
        if method == "GET" and path == "/summary": return "read_summary", None
        return None

    def allowed(self, role, action):
        if role == "feed": return action in {"release", "advisory", "exploited"}
        if role == "scanner": return action == "scan"
        if role == "ops": return action in {"read_advisory", "read_deployment", "read_exposures", "read_summary", "change", "token", "plan"}
        if role == "team": return action in {"read_deployment", "read_exposures"}
        return False

    def path_state_error(self, state, role, caller, action, path_id):
        if action in {"exploited", "read_advisory"}:
            if not is_id(path_id) or path_id not in state["advisories"]: return failure("not_found", 404)
        if action in {"scan", "change", "read_deployment"}:
            if not is_id(path_id) or path_id not in state["deployments"]: return failure("not_found", 404)
            if role == "team" and state["deployments"][path_id]["team_id"] != caller[5:]: return failure("not_found", 404)
        return None

    def test_route(self, method, path, raw_body):
        c = self.conn
        if method == "GET" and path == "/_test/export":
            state = json.loads(c.execute("SELECT value FROM main_state WHERE singleton=1").fetchone()[0])
            retries = c.execute("SELECT caller,key,path,request,status,response FROM idempotency ORDER BY caller,key").fetchall()
            retries = [[*row[:5], json.loads(row[5]) if row[5] is not None else None] for row in retries]
            key = c.execute("SELECT value FROM instance_key WHERE singleton=1").fetchone()[0]
            data = {"state": state, "idempotency": retries, "integrity_key": key}
            signature = self.sign(c, data, key)
            return 200, {"format": "exposure-stage-1", **data, "integrity": signature}
        if method == "POST" and path in ("/_test/reset", "/_test/import"):
            try:
                if not raw_body or len(raw_body) > 10_000_000: raise ValueError()
                body = json.loads(raw_body)
            except (ValueError, json.JSONDecodeError): return failure("validation_failed", 422)
            if path == "/_test/reset":
                state = build_reset(body)
                if state is None: return failure("validation_failed", 422)
                c.execute("UPDATE main_state SET value=? WHERE singleton=1", (compact(state),))
                c.execute("DELETE FROM idempotency")
                return 204, None
            if not self.validate_import(c, body): return failure("validation_failed", 422)
            c.execute("UPDATE main_state SET value=? WHERE singleton=1", (compact(body["state"]),))
            c.execute("DELETE FROM idempotency")
            for row in body["idempotency"]:
                c.execute("INSERT INTO idempotency VALUES (?,?,?,?,?,?)", (row[0], row[1], row[2], row[3], row[4], compact(row[5]) if row[5] is not None else None))
            c.execute("UPDATE instance_key SET value=? WHERE singleton=1", (body["integrity_key"],))
            return 204, None
        return failure("not_found", 404)

    def sign(self, conn, data, key_hex=None):
        if key_hex is None:
            key_hex = conn.execute("SELECT value FROM instance_key WHERE singleton=1").fetchone()[0]
        key = bytes.fromhex(key_hex)
        return hmac.new(key, compact(data).encode(), hashlib.sha256).hexdigest()

    def validate_import(self, conn, body):
        if (not exact(body, ("format", "state", "idempotency", "integrity_key", "integrity"))
                or body["format"] != "exposure-stage-1" or not isinstance(body["state"], dict)
                or not isinstance(body["idempotency"], list)
                or not isinstance(body["integrity_key"], str)
                or not re.fullmatch(r"[0-9a-f]{64}", body["integrity_key"])
                or not isinstance(body["integrity"], str)):
            return False
        data = {"state": body["state"], "idempotency": body["idempotency"],
                "integrity_key": body["integrity_key"]}
        if not hmac.compare_digest(body["integrity"], self.sign(conn, data, body["integrity_key"])): return False
        state = body["state"]
        required = set(fresh_state())
        if set(state) != required or not isinstance(state["deployments"], dict) or not isinstance(state["advisories"], dict) or not is_day(state["day"]): return False
        if not isinstance(state["tokens"], dict) or not isinstance(state["exposures"], dict) or not isinstance(state["plans"], dict): return False
        for item in body["idempotency"]:
            if (not isinstance(item, list) or len(item) != 6 or not isinstance(item[0], str)
                    or not isinstance(item[1], str) or not isinstance(item[2], str)
                    or not isinstance(item[3], str) or not is_int(item[4], 100, 599)):
                return False
        return True

    def apply(self, state, action, path_id, body, query, role, caller):
        if action == "read_deployment": return 200, {"deployment": public_deployment(path_id, state["deployments"][path_id])}
        if action == "read_advisory": return 200, {"advisory": public_advisory(state["advisories"][path_id])}
        if action == "read_exposures": return self.list_exposures(state, query, role, caller)
        if action == "read_summary": return 200, self.summary(state)
        day = body["day"]
        if action == "release":
            versions = state["releases"].setdefault(body["package"], [])
            if any(row["version"] == body["version"] for row in versions): return failure("already_released", 409)
            versions.append({"version": body["version"], "day": day})
            versions.sort(key=lambda row: version_tuple(row["version"]))
            return 201, {"release": {"package": body["package"], "version": body["version"], "day": day}}
        if action == "advisory":
            advisory_id = body["advisory_id"]
            if advisory_id in state["advisories"]: return failure("already_exists", 409)
            state["advisories"][advisory_id] = {
                "advisory_id": advisory_id, "package": body["package"], "ranges": body["ranges"],
                "severity": body["severity"], "likelihood": body["likelihood"],
                "published_day": day, "exploited_day": None}
            refresh_exposures(state, day)
            return 201, {"advisory": public_advisory(state["advisories"][advisory_id])}
        if action == "exploited":
            advisory = state["advisories"][path_id]
            if advisory["exploited_day"] is not None: return failure("already_exploited", 409)
            advisory["exploited_day"] = day
            return 200, {"advisory": public_advisory(advisory)}
        if action == "scan":
            dep = state["deployments"][path_id]
            for item in body["packages"]:
                if not any(row["version"] == item["version"] and row["day"] <= day
                           for row in state["releases"].get(item["package"], [])):
                    return failure("unknown_release", 409)
            dep["packages"] = {item["package"]: item["version"] for item in body["packages"]}
            dep["last_scan_day"] = day
            state["scans"].setdefault(path_id, []).append({"day": day, "packages": dep["packages"].copy()})
            refresh_exposures(state, day)
            return 200, {"deployment": public_deployment(path_id, dep)}
        if action == "change":
            dep = state["deployments"][path_id]
            if "criticality" in body: dep["criticality"] = body["criticality"]
            if "windows" in body: dep["windows"] = body["windows"]
            change = {key: value for key, value in body.items() if key != "day"}
            state["changes"].setdefault(path_id, []).append({"day": day, **change})
            return 200, {"deployment": public_deployment(path_id, dep)}
        if action == "token": return self.change_token(state, body)
        if action == "plan":
            plan_id = str(day)
            if plan_id in state["plans"]: return failure("already_planned", 409)
            plan = self.make_plan(state, day, body["slots"])
            state["plans"][plan_id] = plan
            return 201, {"plan": plan}
        return failure("not_found", 404)

    def change_token(self, state, body):
        if "team_id" in body:
            if body["team_id"] not in state["teams"]: return failure("not_found", 404)
            target = "team:" + body["team_id"]
        else:
            target = body.get("role") or ("feed" if "feed" in body else "scanner")
        new_token = body["token"]
        if new_token in state["tokens"] or new_token in state["retired"]: return failure("token_taken", 409)
        old = next((token for token, owner in state["tokens"].items() if owner == target), None)
        if old is not None:
            del state["tokens"][old]
            state["retired"].append(old)
        state["tokens"][new_token] = target
        if target.startswith("team:"): state["teams"][target[5:]]["token"] = new_token
        else: state[target] = new_token
        return 200, {"token": {"team_id": target[5:] if target.startswith("team:") else target,
                                "day": body["day"]}}

    def list_exposures(self, state, query, role, caller):
        allowed = {"deployment_id", "limit", "after"}
        if set(query) - allowed or any(len(values) != 1 for values in query.values()): return failure("validation_failed", 422)
        dep_filter = query.get("deployment_id", [None])[0]
        after = query.get("after", [None])[0]
        try: limit = int(query.get("limit", ["100"])[0])
        except ValueError: return failure("validation_failed", 422)
        if not is_int(limit, 1, 500): return failure("validation_failed", 422)
        if after is not None:
            parts = after.split("/")
            if len(parts) != 2 or not all(is_id(part) for part in parts): return failure("validation_failed", 422)
        if dep_filter is not None:
            if not is_id(dep_filter) or dep_filter not in state["deployments"]: return failure("not_found", 404)
            if role == "team" and state["deployments"][dep_filter]["team_id"] != caller[5:]: return failure("not_found", 404)
        rows = []
        for item in state["exposures"].values():
            if item["closed_day"] is not None: continue
            dep_id, advisory_id = item["deployment_id"], item["advisory_id"]
            dep = state["deployments"][dep_id]
            if dep_filter is not None and dep_id != dep_filter: continue
            if role == "team" and dep["team_id"] != caller[5:]: continue
            if after is not None and (dep_id, advisory_id) <= tuple(after.split("/")): continue
            advisory = state["advisories"][advisory_id]
            rows.append({"deployment_id": dep_id, "advisory_id": advisory_id,
                         "package": item["package"], "version": item["version"],
                         "opened_day": item["opened_day"], "fix_by": item["fix_by"],
                         "exploited": advisory["exploited_day"] is not None,
                         "overdue": state["day"] > item["fix_by"]})
        rows.sort(key=lambda row: (row["deployment_id"], row["advisory_id"]))
        return 200, {"exposures": rows[:limit], "has_more": len(rows) > limit}

    def summary(self, state):
        open_items = [item for item in state["exposures"].values() if item["closed_day"] is None]
        overdue = exploited = risk = 0
        for item in open_items:
            advisory = state["advisories"][item["advisory_id"]]
            dep = state["deployments"][item["deployment_id"]]
            late = state["day"] > item["fix_by"]
            is_exploited = advisory["exploited_day"] is not None
            overdue += int(late); exploited += int(is_exploited)
            risk += dep["criticality"] * advisory["severity"] * (10 if is_exploited else 1) * (5 if late else 1)
        return {"day": state["day"], "open_exposures": len(open_items),
                "overdue": overdue, "exploited_open": exploited, "risk": risk}

    def make_plan(self, state, day, slots):
        upgrades, selected = [], set()
        while len(upgrades) < slots:
            candidates = []
            for item in state["exposures"].values():
                if item["closed_day"] is not None: continue
                dep_id, advisory_id, package = item["deployment_id"], item["advisory_id"], item["package"]
                dep = state["deployments"][dep_id]
                if day % 7 not in dep["windows"] or (dep_id, package) in selected: continue
                current = dep["packages"].get(package)
                if current is None: continue
                advisory = state["advisories"][advisory_id]
                newer = [release["version"] for release in state["releases"].get(package, [])
                         if release["day"] <= day and version_tuple(release["version"]) > version_tuple(current)
                         and not in_ranges(release["version"], advisory["ranges"])]
                if not newer: continue
                version = min(newer, key=version_tuple)
                late = day > item["fix_by"]
                exploited = advisory["exploited_day"] is not None and advisory["exploited_day"] <= day
                weight = dep["criticality"] * advisory["severity"] * (10 if exploited else 1) * (5 if late else 1)
                candidates.append((-weight, dep_id, advisory_id, package, version))
            if not candidates: break
            _, dep_id, advisory_id, package, version = min(candidates)
            upgrades.append({"deployment_id": dep_id, "package": package, "version": version})
            selected.add((dep_id, package))
        return {"day": day, "slots": slots, "upgrades": upgrades}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, _format, *args): pass

    def respond(self, status, payload=None):
        data = b"" if payload is None else compact(payload).encode()
        self.send_response(status)
        if payload is not None: self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if data: self.wfile.write(data)

    def do_GET(self): self.process_request()
    def do_POST(self): self.process_request()

    def process_request(self):
        try:
            parsed = urlsplit(self.path)
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if 0 <= length <= 10_000_000 else b""
            with GUARD:
                conn = connect()
                try:
                    status, payload = Service(conn).request(self.command, parsed.path,
                                                            parse_qs(parsed.query, keep_blank_values=True),
                                                            self.headers, raw)
                finally: conn.close()
            self.respond(status, payload)
        except (BrokenPipeError, ConnectionResetError): pass
        except Exception:
            try: self.respond(500, {"error": {"code": "internal_error", "message": "internal error"}})
            except (BrokenPipeError, ConnectionResetError): pass


def main():
    with connect() as c: pass
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    server.daemon_threads = True
    server.serve_forever()


if __name__ == "__main__": main()
