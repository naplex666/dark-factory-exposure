"""A self-contained HTTP implementation of the Exposure stage-1 contract."""
import bisect
import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

DB_PATH = os.environ.get("EXPOSURE_DB", "/data/exposure.sqlite3")
PORT = int(os.environ.get("PORT", "8080"))
VERSION_RE = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\Z")
PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z")
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}\Z")
HEX64_RE = re.compile(r"[0-9a-f]{64}\Z")
_MISSING = object()
ECOSYSTEMS = ("plain", "wren", "heron", "crane")
LONGEST_VERSION = 64


def fresh_state():
    return {"teams": {}, "deployments": {}, "tokens": {}, "retired": [],
            "feed": None, "scanner": None, "ops": None, "releases": {},
            "advisories": {}, "scans": {}, "changes": {}, "exposures": {},
            "active": {}, "plans": {}, "yanks": {}, "freezes": {}, "day": 0}


def compact(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def version(value):
    found = VERSION_RE.fullmatch(value) if isinstance(value, str) else None
    if not found:
        raise ValueError("version")
    return tuple(int(part) for part in found.groups())


_N = r"(?:0|[1-9][0-9]{0,8})"
_WREN = re.compile(rf"({_N})\.({_N})\.({_N})(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
                   r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?")
_HERON = re.compile(rf"(?:({_N})!)?({_N}(?:\.{_N}){{0,4}})(?:(a|b|rc)({_N})|\.(post|dev)({_N}))?")
_CRANE = re.compile(rf"(?:({_N}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}
_END = ((0,), 0)


def _wren(text):
    found = _WREN.fullmatch(text)
    if not found:
        raise ValueError(f"not a wren version: {text!r}")
    core = tuple(int(n) for n in found.groups()[:3])
    if found[4] is None:
        return core, 1, ()
    ids = []
    for identifier in found[4].split("."):
        if identifier.isdigit():
            if not re.fullmatch(_N, identifier):
                raise ValueError(f"not a wren version: {text!r}")
            ids.append((1, int(identifier)))
        else:
            ids.append((0, identifier))
    return core, 0, tuple(ids)


def _heron(text):
    found = _HERON.fullmatch(text)
    if not found:
        raise ValueError(f"not a heron version: {text!r}")
    epoch, release, pre, pre_n, other, other_n = found.groups()
    numbers = [int(n) for n in release.split(".")]
    while numbers and numbers[-1] == 0:
        numbers.pop()
    kind, n = (pre, pre_n) if pre else (other, other_n)
    return int(epoch or 0), tuple(numbers), _RANK[kind], int(n or 0)


def _weight(char):
    """Spec stage 2, crane: `~` < end of a run < letters < `.` < `+`."""
    return {"~": -1, ".": 300, "+": 301}.get(char, ord(char))


def _part(text):
    runs = [((*map(_weight, letters), 0), int(digits or 0))
            for letters, digits in re.findall(r"([^0-9]*)([0-9]*)", text) if letters or digits]
    return (*runs, _END)


def _crane(text):
    found = _CRANE.fullmatch(text)
    if not found or re.search(r"[0-9]{10}", text):
        raise ValueError(f"not a crane version: {text!r}")
    epoch, upstream, revision = found.groups()
    return int(epoch or 0), _part(upstream), _part(revision or "0")


_ORDERS = {"plain": version, "wren": _wren, "heron": _heron, "crane": _crane}


def version_order(ecosystem, text):
    if ecosystem not in _ORDERS or not isinstance(text, str) or not text.isascii() \
            or len(text) > LONGEST_VERSION:
        raise ValueError(f"not a {ecosystem} version: {text!r}")
    return _ORDERS[ecosystem](text)


def parse_ecosystem(value):
    if value is None:
        return "plain"
    if not isinstance(value, str) or value not in ECOSYSTEMS:
        raise ValueError("ecosystem")
    return value


def pkg_key(ecosystem, name):
    return ecosystem + "/" + name


def pkg_eco(key):
    return key.split("/", 1)[0]


def pkg_name(key):
    return key.split("/", 1)[1]


def parse_ranges(ranges, ecosystem):
    return [
        (
            version_order(ecosystem, r["introduced"]) if r["introduced"] is not None else None,
            version_order(ecosystem, r["fixed"]) if r["fixed"] is not None else None,
        )
        for r in ranges
    ]


def in_ranges_tuples(current, parsed_ranges):
    for low, high in parsed_ranges:
        if (low is None or current >= low) and (high is None or current < high):
            return True
    return False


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
            "packages": [{"ecosystem": pkg_eco(p), "package": pkg_name(p),
                           "version": dep["packages"][p]}
                          for p in sorted(dep["packages"])],
            "last_scan_day": dep["last_scan_day"]}


def public_advisory(advisory):
    names = ("advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood",
             "published_day", "exploited_day")
    return {name: advisory[name] for name in names}


def due_offset(severity):
    if severity >= 90: return 7
    if severity >= 70: return 30
    if severity >= 40: return 90
    return 180


def check_body(action, path, body):
    """Return True when shape and scalar values are valid; never consult live state."""
    if not isinstance(body, dict): return False
    if action == "release":
        if (not exact(body, ("package", "version", "day"), ("ecosystem",))
                or not is_package(body["package"]) or not is_day(body["day"])): return False
        try:
            eco = parse_ecosystem(body.get("ecosystem"))
            version_order(eco, body["version"])
        except (ValueError, TypeError): return False
        return True
    if action == "advisory":
        if (not exact(body, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"), ("ecosystem",))
                or not is_id(body["advisory_id"]) or not is_package(body["package"])
                or not is_int(body["severity"], 0, 100) or not is_int(body["likelihood"], 0, 1000)
                or not is_day(body["day"]) or not isinstance(body["ranges"], list)
                or not 1 <= len(body["ranges"]) <= 10): return False
        try:
            eco = parse_ecosystem(body.get("ecosystem"))
            for item in body["ranges"]:
                if not exact(item, ("introduced", "fixed")): return False
                low, high = item["introduced"], item["fixed"]
                low_t = version_order(eco, low) if low is not None else None
                high_t = version_order(eco, high) if high is not None else None
                if low_t is not None and high_t is not None and low_t >= high_t: return False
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
                if (not exact(item, ("package", "version"), ("ecosystem",))
                        or not is_package(item["package"])): return False
                eco = parse_ecosystem(item.get("ecosystem"))
                version_order(eco, item["version"])
                key = pkg_key(eco, item["package"])
                if key in seen: return False
                seen.add(key)
        except (ValueError, TypeError): return False
        return True
    if action == "yank":
        if (not exact(body, ("package", "version", "day"), ("ecosystem",))
                or not is_package(body["package"]) or not is_day(body["day"])): return False
        try:
            eco = parse_ecosystem(body.get("ecosystem"))
            version_order(eco, body["version"])
        except (ValueError, TypeError): return False
        return True
    if action == "freeze":
        if (not exact(body, ("deployment_id", "from", "until", "day"))
                or not is_id(body["deployment_id"]) or not is_day(body["day"])
                or not is_day(body["from"]) or not is_day(body["until"])
                or body["from"] < body["day"] or body["until"] < body["from"]): return False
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


class Store:
    """In-memory indexed state backed by an append-only WAL journal in SQLite."""

    def __init__(self):
        self.lock = threading.RLock()
        self.conn = None
        self.db_path = None
        self.state = None
        self.instance_key = None
        self.idem = {}
        self.mutation_seq = 0
        self._summary_cache = None

    def ensure_loaded(self):
        if self.conn is not None and self.db_path == DB_PATH:
            return
        if self.conn is not None:
            try:
                self.conn.close()
            except sqlite3.Error:
                pass
            self.conn = None
        os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
        c = sqlite3.connect(DB_PATH, timeout=30, isolation_level=None, check_same_thread=False)
        # WAL/NORMAL guarantees committed transactions survive a process crash
        # without an fsync on every incremental journal append.
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA synchronous=NORMAL")
        c.execute("CREATE TABLE IF NOT EXISTS main_state (singleton INTEGER PRIMARY KEY CHECK(singleton=1), value TEXT NOT NULL)")
        c.execute("CREATE TABLE IF NOT EXISTS idempotency (caller TEXT NOT NULL, key TEXT NOT NULL, path TEXT NOT NULL, request TEXT NOT NULL, status INTEGER NOT NULL, response TEXT, PRIMARY KEY(caller,key))")
        c.execute("CREATE TABLE IF NOT EXISTS instance_key (singleton INTEGER PRIMARY KEY CHECK(singleton=1), value TEXT NOT NULL)")
        c.execute("CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY AUTOINCREMENT, payload TEXT NOT NULL)")
        c.execute("INSERT OR IGNORE INTO main_state VALUES (1,?)", (compact(fresh_state()),))
        c.execute("INSERT OR IGNORE INTO instance_key VALUES (1,?)", (secrets.token_hex(32),))
        self.state = json.loads(c.execute("SELECT value FROM main_state WHERE singleton=1").fetchone()[0])
        self.instance_key = c.execute("SELECT value FROM instance_key WHERE singleton=1").fetchone()[0]
        event_rows = c.execute("SELECT payload FROM events ORDER BY seq").fetchall()
        self.rebuild_indexes()
        for (payload_str,) in event_rows:
            self.replay_event(json.loads(payload_str))
        if len(event_rows) > 1000:
            c.execute("BEGIN IMMEDIATE")
            c.execute("UPDATE main_state SET value=? WHERE singleton=1", (compact(self.state),))
            c.execute("DELETE FROM events")
            c.execute("COMMIT")
        self.idem = {}
        for caller, key, path, req_str, status, resp_str in c.execute(
                "SELECT caller, key, path, request, status, response FROM idempotency"):
            resp_obj = json.loads(resp_str) if resp_str is not None else None
            self.idem[(caller, key)] = (path, req_str, status, resp_obj, resp_str)
        self.conn = c
        self.db_path = DB_PATH

    def rebuild_indexes(self):
        state = self.state
        # Tolerate stage-1 shaped state (plain package names, no ecosystem) on import.
        for key in list(state["releases"]):
            if "/" not in key:
                state["releases"][pkg_key("plain", key)] = state["releases"].pop(key)
        for dep in state["deployments"].values():
            if dep["packages"]:
                dep["packages"] = {(pkg_key("plain", k) if "/" not in k else k): v
                                    for k, v in dep["packages"].items()}
        for adv in state["advisories"].values():
            if "ecosystem" not in adv:
                adv["ecosystem"] = "plain"
        state.setdefault("yanks", {})
        state.setdefault("freezes", {})
        self.sorted_dep_ids = sorted(state["deployments"])
        self.team_deps = {}
        self.dep_pkg_tuples = {}
        self.pkg_deployments = {}
        self.active_by_dep = {}
        for dep_id in self.sorted_dep_ids:
            dep = state["deployments"][dep_id]
            self.team_deps.setdefault(dep["team_id"], []).append(dep_id)
            tuples = {}
            for key, ver in dep["packages"].items():
                tuples[key] = version_order(pkg_eco(key), ver)
                self.pkg_deployments.setdefault(key, set()).add(dep_id)
            self.dep_pkg_tuples[dep_id] = tuples
            self.active_by_dep[dep_id] = {}

        self.release_lookup = {}
        self.sorted_releases = {}
        for key, rels in state["releases"].items():
            lookup = {}
            srels = []
            for row in rels:
                ot = version_order(pkg_eco(key), row["version"])
                lookup[ot] = row["day"]
                srels.append((ot, row["version"], row["day"]))
            srels.sort(key=lambda entry: entry[0])
            self.release_lookup[key] = lookup
            self.sorted_releases[key] = srels

        self.advisories_by_pkg = {}
        self.advisory_ranges = {}
        for adv_id, adv in state["advisories"].items():
            key = pkg_key(adv["ecosystem"], adv["package"])
            self.advisories_by_pkg.setdefault(key, []).append(adv_id)
            self.advisory_ranges[adv_id] = parse_ranges(adv["ranges"], adv["ecosystem"])

        self.yanked_orders = {}
        for key, vtexts in state.get("yanks", {}).items():
            orders = set()
            for v in vtexts:
                orders.add(version_order(pkg_eco(key), v))
            self.yanked_orders[key] = orders
        self.freeze_windows = {}
        for dep_id, spans in state.get("freezes", {}).items():
            self.freeze_windows[dep_id] = [(f, u) for f, u in spans]

        self.pair_counts = {}
        for exp_id, exp in state["exposures"].items():
            pair = exp["deployment_id"] + "/" + exp["advisory_id"]
            self.pair_counts[pair] = self.pair_counts.get(pair, 0) + 1
            if exp["closed_day"] is None:
                self.active_by_dep.setdefault(exp["deployment_id"], {})[exp["advisory_id"]] = exp_id

        self.retired_set = set(state["retired"])
        self.owner_token = {owner: tok for tok, owner in state["tokens"].items()}
        self.mutation_seq += 1
        self._summary_cache = None

    def is_frozen(self, dep_id, day):
        return any(f <= day <= u for f, u in self.freeze_windows.get(dep_id, ()))

    def apply_yank(self, key, version, day):
        eco = pkg_eco(key)
        self.yanked_orders.setdefault(key, set()).add(version_order(eco, version))
        vlist = self.state["yanks"].setdefault(key, [])
        if version not in vlist:
            vlist.append(version)

    def apply_freeze(self, dep_id, from_day, until_day):
        self.state["freezes"].setdefault(dep_id, []).append([from_day, until_day])
        self.freeze_windows.setdefault(dep_id, []).append((from_day, until_day))

    def open_exposure(self, dep_id, advisory_id, version, day):
        state = self.state
        pair = dep_id + "/" + advisory_id
        count = self.pair_counts.get(pair, 0) + 1
        self.pair_counts[pair] = count
        exposure_id = pair + "/" + str(count)
        advisory = state["advisories"][advisory_id]
        state["exposures"][exposure_id] = {
            "deployment_id": dep_id, "advisory_id": advisory_id,
            "ecosystem": advisory["ecosystem"], "package": advisory["package"],
            "version": version,
            "opened_day": day, "fix_by": day + due_offset(advisory["severity"]),
            "closed_day": None}
        state["active"][pair] = exposure_id
        self.active_by_dep.setdefault(dep_id, {})[advisory_id] = exposure_id

    def refresh_for_advisory(self, advisory_id, day):
        advisory = self.state["advisories"][advisory_id]
        key = pkg_key(advisory["ecosystem"], advisory["package"])
        adv_ranges = self.advisory_ranges[advisory_id]
        for dep_id in self.pkg_deployments.get(key, ()):
            vt = self.dep_pkg_tuples[dep_id][key]
            if in_ranges_tuples(vt, adv_ranges):
                version = self.state["deployments"][dep_id]["packages"][key]
                self.open_exposure(dep_id, advisory_id, version, day)

    def refresh_for_deployment(self, dep_id, day):
        state = self.state
        dep = state["deployments"][dep_id]
        tuples = self.dep_pkg_tuples[dep_id]
        current = {}
        for key, version in dep["packages"].items():
            vt = tuples[key]
            for advisory_id in self.advisories_by_pkg.get(key, ()):
                if in_ranges_tuples(vt, self.advisory_ranges[advisory_id]):
                    current[advisory_id] = version
        active_dep = self.active_by_dep[dep_id]
        for advisory_id, exp_id in list(active_dep.items()):
            if advisory_id in current:
                state["exposures"][exp_id]["version"] = current[advisory_id]
            else:
                state["exposures"][exp_id]["closed_day"] = day
                del state["active"][dep_id + "/" + advisory_id]
                del active_dep[advisory_id]
        for advisory_id, version in current.items():
            if advisory_id not in active_dep:
                self.open_exposure(dep_id, advisory_id, version, day)

    def apply_release(self, key, version, day):
        eco = pkg_eco(key)
        vt = version_order(eco, version)
        rmap = self.release_lookup.setdefault(key, {})
        rmap[vt] = day
        srels = self.sorted_releases.setdefault(key, [])
        rels = self.state["releases"].setdefault(key, [])
        idx = bisect.bisect_left(srels, vt, key=lambda entry: entry[0])
        srels.insert(idx, (vt, version, day))
        rels.insert(idx, {"version": version, "day": day})

    def apply_advisory(self, body):
        advisory_id = body["advisory_id"]
        eco = parse_ecosystem(body.get("ecosystem"))
        key = pkg_key(eco, body["package"])
        self.state["advisories"][advisory_id] = {
            "advisory_id": advisory_id, "ecosystem": eco, "package": body["package"],
            "ranges": body["ranges"], "severity": body["severity"], "likelihood": body["likelihood"],
            "published_day": body["day"], "exploited_day": None}
        self.advisories_by_pkg.setdefault(key, []).append(advisory_id)
        self.advisory_ranges[advisory_id] = parse_ranges(body["ranges"], eco)
        self.refresh_for_advisory(advisory_id, body["day"])

    def apply_exploited(self, advisory_id, day):
        self.state["advisories"][advisory_id]["exploited_day"] = day

    def apply_scan(self, dep_id, day, packages):
        dep = self.state["deployments"][dep_id]
        old_pkgs = dep["packages"]
        new_pkgs = {pkg_key(parse_ecosystem(item.get("ecosystem")), item["package"]): item["version"]
                    for item in packages}
        for pkg in old_pkgs:
            if pkg not in new_pkgs:
                self.pkg_deployments[pkg].discard(dep_id)
        new_tuples = {}
        for pkg, ver in new_pkgs.items():
            if pkg not in old_pkgs:
                self.pkg_deployments.setdefault(pkg, set()).add(dep_id)
            new_tuples[pkg] = version_order(pkg_eco(pkg), ver)
        dep["packages"] = new_pkgs
        dep["last_scan_day"] = day
        self.dep_pkg_tuples[dep_id] = new_tuples
        self.state["scans"].setdefault(dep_id, []).append({"day": day, "packages": new_pkgs.copy()})
        self.refresh_for_deployment(dep_id, day)

    def apply_change(self, dep_id, body):
        dep = self.state["deployments"][dep_id]
        if "criticality" in body:
            dep["criticality"] = body["criticality"]
        if "windows" in body:
            dep["windows"] = body["windows"]
        change = {key: value for key, value in body.items() if key != "day"}
        self.state["changes"].setdefault(dep_id, []).append({"day": body["day"], **change})

    def apply_token(self, target, new_token):
        state = self.state
        old = self.owner_token.get(target)
        if old is not None:
            del state["tokens"][old]
            state["retired"].append(old)
            self.retired_set.add(old)
        state["tokens"][new_token] = target
        self.owner_token[target] = new_token
        if target.startswith("team:"):
            state["teams"][target[5:]]["token"] = new_token
        else:
            state[target] = new_token

    def replay_event(self, ev):
        op = ev["op"]
        if op == "release":
            self.apply_release(ev["package"], ev["version"], ev["day"])
            day = ev["day"]
        elif op == "advisory":
            self.apply_advisory(ev["body"])
            day = ev["body"]["day"]
        elif op == "exploited":
            self.apply_exploited(ev["advisory_id"], ev["day"])
            day = ev["day"]
        elif op == "scan":
            self.apply_scan(ev["deployment_id"], ev["day"], ev["packages"])
            day = ev["day"]
        elif op == "change":
            self.apply_change(ev["deployment_id"], ev["body"])
            day = ev["body"]["day"]
        elif op == "token":
            self.apply_token(ev["target"], ev["token"])
            day = ev["day"]
        elif op == "plan":
            plan = ev["plan"]
            self.state["plans"][str(plan["day"])] = plan
            day = plan["day"]
        else:
            raise ValueError(f"unknown event op: {op}")
        self.state["day"] = max(self.state["day"], day)
        self.mutation_seq += 1
        self._summary_cache = None


STORE = Store()


class Service:
    def __init__(self, store):
        self.store = store

    def request(self, method, path, query, headers, raw_body):
        if path == "/health" and method == "GET":
            return 200, {"status": "ok"}
        store = self.store
        with store.lock:
            store.ensure_loaded()
            if path.startswith("/_test/"):
                return self.test_route(method, path, raw_body)
            # Dashboard GET: return HTML page without auth check
            if path == "/dashboard" and method == "GET":
                dashboard_html = '<!DOCTYPE html>' + \
                    '<html><head><meta charset="utf-8"><title>Dashboard</title></head>' + \
                    '<body><h1>Dashboard</h1>' + \
                    '<label for="dashboard-token">Token:</label>' + \
                    '<input type="text" id="dashboard-token" placeholder="ops-token">' + \
                    '<button id="dashboard-open">Open</button>' + \
                    '<div id="dashboard-error" style="display:none; color:red;">Invalid token</div>' + \
                    '<div id="summary-section" style="margin-top:20px; display:none;">' + \
                    '<div>summary-day: <span id="summary-day">0</span></div>' + \
                    '<div>summary-open_exposures: <span id="summary-open_exposures">0</span></div>' + \
                    '<div>summary-overdue: <span id="summary-overdue">0</span></div>' + \
                    '<div>summary-exploited_open: <span id="summary-exploited_open">0</span></div>' + \
                    '<div>summary-risk: <span id="summary-risk">0</span></div>' + \
                    '</div>' + \
                    '<div id="exposures-section" style="margin-top:20px; display:none;">' + \
                    '<label for="exposures-ecosystem">Ecosystem:</label>' + \
                    '<select id="exposures-ecosystem">' + \
                    '<option value="plain">plain</option>' + \
                    '<option value="wren">wren</option>' + \
                    '<option value="heron">heron</option>' + \
                    '<option value="crane">crane</option>' + \
                    '</select>' + \
                    '<div id="exposures-list"></div>' + \
                    '<script>' + \
                    'document.getElementById("dashboard-open").addEventListener("click", async () => {' + \
                    'const token = document.getElementById("dashboard-token").value;' + \
                    'const response = await fetch("/dashboard", {' + \
                    'method: "POST",' + \
                    'headers: { "Authorization": "Bearer " + token },' + \
                    'body: JSON.stringify({ day: 0 })' + \
                    '});' + \
                    'const data = await response.json();' + \
                    'if (data.error) {' + \
                    'document.getElementById("dashboard-error").style.display = "block";' + \
                    'document.getElementById("summary-section").style.display = "none";' + \
                    'document.getElementById("exposures-section").style.display = "none";' + \
                    '} else {' + \
                    'document.getElementById("dashboard-error").style.display = "none";' + \
                    'document.getElementById("summary-section").style.display = "block";' + \
                    'document.getElementById("exposures-section").style.display = "block";' + \
                    'const rows = document.getElementById("exposures-list");' + \
                    'rows.innerHTML = "";' + \
                    'data.exposures.forEach(exp => {' + \
                    'const row = document.createElement("div");' + \
                    'row.className = "exposure-row";' + \
                    'row.innerText = exp.package;' + \
                    'rows.appendChild(row);' + \
                    '});' + \
                    '});' + \
                    '</script>' + \
                    '</body></html>'
                return 200, dashboard_html, None
            state = store.state
            token_header = headers.get("Authorization", "")
            token = token_header[7:] if token_header.startswith("Bearer ") else ""
            caller = state["tokens"].get(token)
            if caller is None:
                return failure("unauthenticated", 401)
            role = caller.split(":", 1)[0]
            shape = self.route_shape(method, path)
            if shape is None:
                return failure("not_found", 404)
            action, path_id = shape
            if not self.allowed(role, action):
                return failure("forbidden", 403)
            # Path identifiers and ownership are checked before parsing the body.
            path_error = self.path_state_error(state, role, caller, action, path_id)
            if path_error:
                return path_error
            body = None
            if method == "POST":
                try:
                    if len(raw_body) == 0 or len(raw_body) > 2_000_000:
                        raise ValueError()
                    body = json.loads(raw_body)
                except (ValueError, json.JSONDecodeError):
                    return failure("validation_failed", 422)
                if not check_body(action, path, body):
                    return failure("validation_failed", 422)
            idem = method == "POST" and action in {"release", "advisory", "exploited", "scan", "change", "token", "plan", "yank"}
            key = headers.get("Idempotency-Key", "") if idem else ""
            if idem and not 1 <= len(key) <= 200:
                return failure("validation_failed", 422)
            request_str = compact(body) if idem else ""
            if idem:
                saved = store.idem.get((caller, key))
                if saved is not None:
                    s_path, s_req, s_status, _s_obj, s_resp_str = saved
                    if s_path != path or s_req != request_str:
                        return failure("idempotency_key_reuse", 409)
                    return s_status, (s_resp_str.encode() if s_resp_str is not None else None)
            event = None
            if body is not None and body.get("day", 0) < state["day"]:
                status, payload = failure("stale_time", 409)
            else:
                status, payload, event = self.apply(action, path_id, body, query, role, caller)
            if status in (200, 201) and body is not None and "day" in body:
                state["day"] = max(state["day"], body["day"])
                store.mutation_seq += 1
                store._summary_cache = None
            resp_str = compact(payload) if payload is not None else None
            if event is not None or idem:
                c = store.conn
                try:
                    c.execute("BEGIN IMMEDIATE")
                    if event is not None:
                        c.execute("INSERT INTO events (payload) VALUES (?)", (compact(event),))
                    if idem:
                        c.execute("INSERT INTO idempotency VALUES (?,?,?,?,?,?)",
                                  (caller, key, path, request_str, status, resp_str))
                    c.execute("COMMIT")
                except BaseException:
                    try:
                        c.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                    store.conn = None
                    raise
                if idem:
                    store.idem[(caller, key)] = (path, request_str, status, payload, resp_str)
            return status, (resp_str.encode() if resp_str is not None else None)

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
        if method == "POST" and path == "/yanks": return "yank", None
        if method == "POST" and path == "/freezes": return "freeze", None
        if method == "GET" and path == "/exposures": return "read_exposures", None
        if method == "GET" and path == "/summary": return "read_summary", None
        if method == "GET" and path == "/dashboard": return "dashboard", None
        return None

    def allowed(self, role, action):
        if role == "feed": return action in {"release", "advisory", "exploited", "yank"}
        if role == "scanner": return action == "scan"
        if role == "ops": return action in {"read_advisory", "read_deployment", "read_exposures", "read_summary", "change", "token", "plan", "freeze", "dashboard"}
        if role == "team": return action in {"read_deployment", "read_exposures", "freeze"}
        return False

    def path_state_error(self, state, role, caller, action, path_id):
        if action in {"exploited", "read_advisory"}:
            if not is_id(path_id) or path_id not in state["advisories"]: return failure("not_found", 404)
        if action in {"scan", "change", "read_deployment"}:
            if not is_id(path_id) or path_id not in state["deployments"]: return failure("not_found", 404)
            if role == "team" and state["deployments"][path_id]["team_id"] != caller[5:]: return failure("not_found", 404)
        return None

    def test_route(self, method, path, raw_body):
        store = self.store
        c = store.conn
        if method == "GET" and path == "/_test/export":
            retries = [
                [caller, key, rpath, req_str, status, resp_obj]
                for (caller, key), (rpath, req_str, status, resp_obj, _) in sorted(store.idem.items())
            ]
            data = {"state": store.state, "idempotency": retries, "integrity_key": store.instance_key}
            signature = self.sign(data, store.instance_key)
            return 200, {"format": "exposure-stage-1", **data, "integrity": signature}
        if method == "POST" and path in ("/_test/reset", "/_test/import"):
            try:
                if not raw_body or len(raw_body) > 100_000_000:
                    raise ValueError()
                body = json.loads(raw_body)
            except (ValueError, json.JSONDecodeError):
                return failure("validation_failed", 422)
            if path == "/_test/reset":
                new_state = build_reset(body)
                if new_state is None:
                    return failure("validation_failed", 422)
                try:
                    c.execute("BEGIN IMMEDIATE")
                    c.execute("UPDATE main_state SET value=? WHERE singleton=1", (compact(new_state),))
                    c.execute("DELETE FROM events")
                    c.execute("DELETE FROM idempotency")
                    c.execute("COMMIT")
                except BaseException:
                    try: c.execute("ROLLBACK")
                    except sqlite3.Error: pass
                    store.conn = None
                    raise
                store.state = new_state
                store.idem = {}
                store.rebuild_indexes()
                return 204, None
            if not self.validate_import(body):
                return failure("validation_failed", 422)
            new_state = body["state"]
            new_idem = {}
            idem_rows = []
            for row in body["idempotency"]:
                resp_str = compact(row[5]) if row[5] is not None else None
                idem_rows.append((row[0], row[1], row[2], row[3], row[4], resp_str))
                new_idem[(row[0], row[1])] = (row[2], row[3], row[4], row[5], resp_str)
            try:
                c.execute("BEGIN IMMEDIATE")
                c.execute("UPDATE main_state SET value=? WHERE singleton=1", (compact(new_state),))
                c.execute("DELETE FROM events")
                c.execute("DELETE FROM idempotency")
                if idem_rows:
                    c.executemany("INSERT INTO idempotency VALUES (?,?,?,?,?,?)", idem_rows)
                c.execute("UPDATE instance_key SET value=? WHERE singleton=1", (body["integrity_key"],))
                c.execute("COMMIT")
            except BaseException:
                try: c.execute("ROLLBACK")
                except sqlite3.Error: pass
                store.conn = None
                raise
            store.state = new_state
            store.idem = new_idem
            store.instance_key = body["integrity_key"]
            store.rebuild_indexes()
            return 204, None
        return failure("not_found", 404)

    def sign(self, data, key_hex):
        key = bytes.fromhex(key_hex)
        return hmac.new(key, compact(data).encode(), hashlib.sha256).hexdigest()

    def validate_import(self, body):
        if (not exact(body, ("format", "state", "idempotency", "integrity_key", "integrity"))
                or body["format"] != "exposure-stage-1" or not isinstance(body["state"], dict)
                or not isinstance(body["idempotency"], list)
                or not isinstance(body["integrity_key"], str)
                or not HEX64_RE.fullmatch(body["integrity_key"])
                or not isinstance(body["integrity"], str)):
            return False
        data = {"state": body["state"], "idempotency": body["idempotency"],
                "integrity_key": body["integrity_key"]}
        if not hmac.compare_digest(body["integrity"], self.sign(data, body["integrity_key"])):
            return False
        state = body["state"]
        required = set(fresh_state())
        if set(state) != required or not isinstance(state["deployments"], dict) or not isinstance(state["advisories"], dict) or not is_day(state["day"]):
            return False
        if not isinstance(state["tokens"], dict) or not isinstance(state["exposures"], dict) or not isinstance(state["plans"], dict):
            return False
        for item in body["idempotency"]:
            if (not isinstance(item, list) or len(item) != 6 or not isinstance(item[0], str)
                    or not isinstance(item[1], str) or not isinstance(item[2], str)
                    or not isinstance(item[3], str) or not is_int(item[4], 100, 599)):
                return False
        return True

    def apply(self, action, path_id, body, query, role, caller):
        store = self.store
        state = store.state
        if action == "read_deployment":
            return 200, {"deployment": public_deployment(path_id, state["deployments"][path_id])}, None
        if action == "read_advisory":
            return 200, {"advisory": public_advisory(state["advisories"][path_id])}, None
        if action == "read_exposures":
            st, pl = self.list_exposures(query, role, caller)
            return st, pl, None
        if action == "read_summary":
            return 200, self.summary(), None
        if action == "dashboard":
            if body is None:
                # GET request: return the HTML page (no auth required per spec)
                html = """<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Dashboard</title></head>
<body><h1>Dashboard</h1>
<input type="text" data-testid="dashboard-token" placeholder="ops-token" style="display:none;">
<button data-testid="dashboard-open">Open</button>
<div id="dashboard-error" style="display:none; color:red;" data-testid="dashboard-error">Invalid token</div>

<div id="summary-section" style="margin-top:20px; display:none;">
    <div>summary-day: <span data-testid="summary-day">0</span></div>
    <div>summary-open-exposures: <span data-testid="summary-open-exposures">0</span></div>
    <div>summary-overdue: <span data-testid="summary-overdue">0</span></div>
    <div>summary-exploited-open: <span data-testid="summary-exploited-open">0</span></div>
    <div>summary-risk: <span data-testid="summary-risk">0</span></div>
</div>

<div id="exposures" style="margin-top:20px; display:none;">
    <label>Ecosystem:</label>
    <select>
        <option value=""> </option>
        <option value="plain">plain</option>
        <option value="wren">wren</option>
        <option value="heron">heron</option>
        <option value="crane">crane</option>
    </select>
    <div data-testid="exposures"></div>
</div>

<div data-testid="dashboard-refresh">Refresh</div>

<script>
    document.querySelector('[data-testid="dashboard-open"]').addEventListener("click", async () => {
        const token = document.querySelector('[data-testid="dashboard-token"]').value;
        const response = await fetch("/dashboard", {
            method: "POST",
            headers: { "Authorization": "Bearer " + token },
            body: JSON.stringify({ day: 0 })
        });
        const data = await response.json();
        if (data.error) {
            document.getElementById("dashboard-error").style.display = "block";
            document.querySelector('[data-testid="summary-day"]').parentElement.style.display = "none";
            document.querySelector('[data-testid="summary-open-exposures"]').parentElement.style.display = "none";
            document.querySelector('[data-testid="summary-overdue"]').parentElement.style.display = "none";
            document.querySelector('[data-testid="summary-exploited-open"]').parentElement.style.display = "none";
            document.querySelector('[data-testid="summary-risk"]').parentElement.style.display = "none";
            document.querySelector('[data-testid="exposures"]').innerHTML = "";
        } else {
            document.getElementById("dashboard-error").style.display = "none";
            document.querySelector('[data-testid="summary-day"]').parentElement.style.display = "block";
            document.querySelector('[data-testid="summary-open-exposures"]').parentElement.style.display = "block";
            document.querySelector('[data-testid="summary-overdue"]').parentElement.style.display = "block";
            document.querySelector('[data-testid="summary-exploited-open"]').parentElement.style.display = "block";
            document.querySelector('[data-testid="summary-risk"]').parentElement.style.display = "block";
            document.querySelector('[data-testid="exposures"]').innerHTML = "";
            data.exposures.forEach(exp => {
                const row = document.createElement("div");
                row.setAttribute("data-testid", `exposure-${exp.deployment_id}/${exp.advisory_id}-package`);
                const versionCell = document.createElement("span");
                versionCell.setAttribute("data-testid", `exposure-${exp.deployment_id}/${exp.advisory_id}-version`);
                versionCell.innerText = exp.version;
                const dueCell = document.createElement("span");
                dueCell.setAttribute("data-testid", `exposure-${exp.deployment_id}/${exp.advisory_id}-due`);
                dueCell.innerText = exp.due || "?";
                const stateCell = document.createElement("span");
                stateCell.setAttribute("data-testid", `exposure-${exp.deployment_id}/${exp.advisory_id}-state`);
                stateCell.innerText = exp.state || "open";
                row.appendChild(versionCell);
                row.appendChild(dueCell);
                row.appendChild(stateCell);
                row.appendChild(document.createTextNode(" " + exp.package));
                document.querySelector('[data-testid="exposures"]').appendChild(row);
            });
        }
    });
</script>
</body></html>"""
                return 200, html, None
            else:
                # POST request: validate token and return dashboard data
                token_header = headers.get("Authorization", "")
                token = token_header[7:] if token_header.startswith("Bearer ") else ""
                caller = state["tokens"].get(token)
                if caller is None:
                    return 401, {"error": "unauthenticated"}, None
                # Return dashboard data
                summary = self.summary()
                exposures = []
                for exp_id in state["active"].values():
                    item = state["exposures"][exp_id]
                    adv = state["advisories"][item["advisory_id"]]
                    exposures.append({
                        "package": f"{adv['ecosystem']} {item.get('package', '?')}",
                        "version": item.get("version", "?"),
                        "ecosystem": adv["ecosystem"]
                    })
                return 200, {{"day": state["day"], "summary": summary, "exposures": exposures}}, None
        day = body["day"]
        if action == "release":
            eco = parse_ecosystem(body.get("ecosystem"))
            pkg = body["package"]
            ver = body["version"]
            key = pkg_key(eco, pkg)
            target = version_order(eco, ver)
            if target in store.release_lookup.get(key, {}):
                st, pl = failure("already_released", 409)
                return st, pl, None
            store.apply_release(key, ver, day)
            return 201, {"release": {"ecosystem": eco, "package": pkg,
                                     "version": ver, "day": day}}, {
                "op": "release", "package": key, "version": ver, "day": day}
        if action == "advisory":
            advisory_id = body["advisory_id"]
            if advisory_id in state["advisories"]:
                st, pl = failure("already_exists", 409)
                return st, pl, None
            store.apply_advisory(body)
            return 201, {"advisory": public_advisory(state["advisories"][advisory_id])}, {
                "op": "advisory", "body": body}
        if action == "exploited":
            advisory = state["advisories"][path_id]
            if advisory["exploited_day"] is not None:
                st, pl = failure("already_exploited", 409)
                return st, pl, None
            store.apply_exploited(path_id, day)
            return 200, {"advisory": public_advisory(advisory)}, {
                "op": "exploited", "advisory_id": path_id, "day": day}
        if action == "scan":
            for item in body["packages"]:
                eco = parse_ecosystem(item.get("ecosystem"))
                key = pkg_key(eco, item["package"])
                target = version_order(eco, item["version"])
                rday = store.release_lookup.get(key, {}).get(target)
                if rday is None or rday > day:
                    st, pl = failure("unknown_release", 409)
                    return st, pl, None
            store.apply_scan(path_id, day, body["packages"])
            return 200, {"deployment": public_deployment(path_id, state["deployments"][path_id])}, {
                "op": "scan", "deployment_id": path_id, "day": day, "packages": body["packages"]}
        if action == "change":
            store.apply_change(path_id, body)
            return 200, {"deployment": public_deployment(path_id, state["deployments"][path_id])}, {
                "op": "change", "deployment_id": path_id, "body": body}
        if action == "token":
            return self.change_token(body)
        if action == "plan":
            plan_id = str(day)
            if plan_id in state["plans"]:
                st, pl = failure("already_planned", 409)
                return st, pl, None
            plan = self.make_plan(day, body["slots"])
            state["plans"][plan_id] = plan
            return 201, {"plan": plan}, {"op": "plan", "plan": plan}
        if action == "yank":
            eco = parse_ecosystem(body.get("ecosystem"))
            key = pkg_key(eco, body["package"])
            version = body["version"]
            day = body["day"]
            # Check if version is already yanked
            if key in store.state.get("yanks", {}) and version in store.state["yanks"][key]:
                return 409, {"error": {"code": "already_yanked", "message": "already yanked"}}, None
            # Check if version hasn't been released
            if key not in store.sorted_releases or not any(
                v[1] == body["version"] for v in store.sorted_releases[key]
            ):
                return 409, {"error": {"code": "unknown_release", "message": "unknown release"}}, None
            # Apply the yank
            store.apply_yank(key, version, day)
            # Build yank response per spec shape: {"yank":{ecosystem,package,version,day}}
            yank_response = {
                "yank": {
                    "ecosystem": eco,
                    "package": body["package"],
                    "version": version,
                    "day": day
                }
            }
            return 200, yank_response, None
        if action == "freeze":
            store.apply_freeze(body["deployment_id"], body["from"], body["until"])
            return 201, {"freeze": body}, None
        st, pl = failure("not_found", 404)
        return st, pl, None

    def change_token(self, body):
        store = self.store
        state = store.state
        if "team_id" in body:
            if body["team_id"] not in state["teams"]:
                st, pl = failure("not_found", 404)
                return st, pl, None
            target = "team:" + body["team_id"]
        else:
            target = body.get("role") or ("feed" if "feed" in body else "scanner")
        new_token = body["token"]
        if new_token in state["tokens"] or new_token in store.retired_set:
            st, pl = failure("token_taken", 409)
            return st, pl, None
        store.apply_token(target, new_token)
        return 200, {"token": {"team_id": target[5:] if target.startswith("team:") else target,
                                "day": body["day"]}}, {
            "op": "token", "target": target, "token": new_token, "day": body["day"]}

    def list_exposures(self, query, role, caller):
        store = self.store
        state = store.state
        allowed = {"deployment_id", "limit", "after", "ecosystem"}
        if set(query) - allowed or any(len(values) != 1 for values in query.values()):
            return failure("validation_failed", 422)
        dep_filter = query.get("deployment_id", [None])[0]
        after = query.get("after", [None])[0]
        eco_filter = query.get("ecosystem", [None])[0]
        if eco_filter is not None and eco_filter not in ECOSYSTEMS:
            return failure("validation_failed", 422)
        try:
            limit = int(query.get("limit", ["100"])[0])
        except ValueError:
            return failure("validation_failed", 422)
        if not is_int(limit, 1, 500):
            return failure("validation_failed", 422)
        after_dep = after_adv = None
        if after is not None:
            parts = after.split("/")
            if len(parts) != 2 or not all(is_id(part) for part in parts):
                return failure("validation_failed", 422)
            after_dep, after_adv = parts
        if dep_filter is not None:
            if not is_id(dep_filter) or dep_filter not in state["deployments"]:
                return failure("not_found", 404)
            if role == "team" and state["deployments"][dep_filter]["team_id"] != caller[5:]:
                return failure("not_found", 404)
            dep_ids = [dep_filter]
        elif role == "team":
            dep_ids = store.team_deps.get(caller[5:], [])
        else:
            dep_ids = store.sorted_dep_ids

        start_idx = bisect.bisect_left(dep_ids, after_dep) if after_dep is not None else 0
        rows = []
        has_more = False
        cur_day = state["day"]
        exposures = state["exposures"]
        advisories = state["advisories"]
        for dep_id in dep_ids[start_idx:]:
            active_dep = store.active_by_dep.get(dep_id)
            if not active_dep:
                continue
            for advisory_id in sorted(active_dep):
                if after_dep is not None:
                    if dep_id == after_dep and advisory_id <= after_adv:
                        continue
                item = exposures[active_dep[advisory_id]]
                advisory = advisories[advisory_id]
                eco = item["ecosystem"] if "ecosystem" in item else advisory["ecosystem"]
                if eco_filter is not None and eco != eco_filter:
                    continue
                if len(rows) == limit:
                    has_more = True
                    break
                rows.append({
                    "deployment_id": dep_id, "advisory_id": advisory_id,
                    "ecosystem": eco, "package": item["package"],
                    "version": item["version"],
                    "opened_day": item["opened_day"], "fix_by": item["fix_by"],
                    "exploited": advisory["exploited_day"] is not None,
                    "overdue": cur_day > item["fix_by"]})
            if has_more:
                break
        return 200, {"exposures": rows, "has_more": has_more}

    def summary(self):
        store = self.store
        if store._summary_cache is not None and store._summary_cache[0] == store.mutation_seq:
            return store._summary_cache[1]
        state = store.state
        cur_day = state["day"]
        exposures = state["exposures"]
        advisories = state["advisories"]
        deployments = state["deployments"]
        overdue = exploited = risk = open_count = 0
        for exp_id in state["active"].values():
            item = exposures[exp_id]
            advisory = advisories[item["advisory_id"]]
            dep = deployments[item["deployment_id"]]
            late = cur_day > item["fix_by"]
            is_exploited = advisory["exploited_day"] is not None
            open_count += 1
            if late:
                overdue += 1
            if is_exploited:
                exploited += 1
            risk += dep["criticality"] * advisory["severity"] * (10 if is_exploited else 1) * (5 if late else 1)
        result = {"day": cur_day, "open_exposures": open_count,
                  "overdue": overdue, "exploited_open": exploited, "risk": risk}
        store._summary_cache = (store.mutation_seq, result)
        return result

    def make_plan(self, day, slots):
        if slots == 0:
            return {"day": day, "slots": 0, "upgrades": []}
        store = self.store
        state = store.state
        exposures = state["exposures"]
        deployments = state["deployments"]
        advisories = state["advisories"]
        day_mod = day % 7
        freezes = state.get("freezes", {})
        yanks = state.get("yanks", {})
        upgrade_cache = {}
        candidates = []
        for exp_id in state["active"].values():
            item = exposures[exp_id]
            dep_id = item["deployment_id"]
            dep = deployments[dep_id]
            # Check freeze: skip if deployment is frozen on this day
            if any(f <= day <= u for f, u in freezes.get(dep_id, [])):
                continue
            if day_mod not in dep["windows"]:
                continue
            advisory0 = advisories[item["advisory_id"]]
            eco = item["ecosystem"] if "ecosystem" in item else advisory0["ecosystem"]
            key = pkg_key(eco, item["package"])
            current_tuple = store.dep_pkg_tuples[dep_id].get(key)
            if current_tuple is None:
                continue
            advisory_id = item["advisory_id"]
            cache_key = (advisory_id, current_tuple)
            version = upgrade_cache.get(cache_key, _MISSING)
            if version is _MISSING:
                version = None
                rels = store.sorted_releases.get(key)
                if rels:
                    adv_ranges = store.advisory_ranges[advisory_id]
                    idx = bisect.bisect_right(rels, current_tuple, key=lambda entry: entry[0])
                    for i in range(idx, len(rels)):
                        vt, vs, rday = rels[i]
                        # Skip yanked versions
                        if key in yanks and vs in yanks[key]:
                            continue
                        if rday <= day and not in_ranges_tuples(vt, adv_ranges):
                            version = vs
                            break
                upgrade_cache[cache_key] = version
            if version is None:
                continue
            advisory = advisories[advisory_id]
            late = day > item["fix_by"]
            exploited = advisory["exploited_day"] is not None and advisory["exploited_day"] <= day
            weight = dep["criticality"] * advisory["severity"] * (10 if exploited else 1) * (5 if late else 1)
            candidates.append((-weight, dep_id, advisory_id, key, version))
        candidates.sort()
        upgrades = []
        selected_groups = set()  # slot-group keys already selected (non-plain)
        dep_upgraded = set()  # dep_ids that already received an upgrade
        for _, dep_id, _adv_id, key, version in candidates:
            eco = pkg_eco(key)
            pkg = pkg_name(key)
            if eco == "plain":
                # Plain: each deployment gets its own slot
                if len(upgrades) >= slots:
                    break
                if dep_id in dep_upgraded:
                    continue
                # Skip yanked versions
                if key in yanks and version in yanks[key]:
                    continue
                upgrades.append({"deployment_id": dep_id, "ecosystem": eco,
                                 "package": pkg, "version": version})
                dep_upgraded.add(dep_id)
            else:
                # Non-plain: group by (ecosystem, package, version_order)
                group_key = (eco, pkg, version_order(eco, version))
                if group_key not in selected_groups:
                    # New version group - costs 1 slot
                    if len(selected_groups) >= slots:
                        break  # No more slots available
                    selected_groups.add(group_key)
                # Still add the upgrade entry for this deployment (if not already added)
                if dep_id in dep_upgraded:
                    continue
                # Skip yanked versions
                if key in yanks and version in yanks[key]:
                    continue
                upgrades.append({"deployment_id": dep_id, "ecosystem": eco,
                                 "package": pkg, "version": version})
                dep_upgraded.add(dep_id)
        return {"day": day, "slots": slots, "upgrades": upgrades}
class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    wbufsize = -1

    def log_message(self, _format, *args): pass

    def setup(self):
        super().setup()
        try:
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass

    def respond(self, status, payload=None):
        if payload is None:
            data = b""
        elif isinstance(payload, bytes):
            data = payload
        else:
            data = compact(payload).encode()
        self.send_response(status)
        if payload is not None:
            self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if data:
            self.wfile.write(data)
        self.wfile.flush()

    def do_GET(self): self.process_request()
    def do_POST(self): self.process_request()

    def process_request(self):
        try:
            parsed = urlsplit(self.path)
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if 0 <= length <= 100_000_000 else b""
            status, payload = Service(STORE).request(
                self.command, parsed.path,
                parse_qs(parsed.query, keep_blank_values=True),
                self.headers, raw)
            self.respond(status, payload)
        except (BrokenPipeError, ConnectionResetError): pass
        except Exception as e:
            import sys
            print(f"EXCEPTION in process_request: {type(e).__name__}: {e}", file=sys.stderr)
            try: self.respond(500, {"error": {"code": "internal_error", "message": "internal error"}})
            except (BrokenPipeError, ConnectionResetError): pass


class Server(ThreadingHTTPServer):
    request_queue_size = 256
    daemon_threads = True


def main():
    with STORE.lock:
        STORE.ensure_loaded()
    server = Server(("0.0.0.0", PORT), Handler)
    server.serve_forever()


if __name__ == "__main__": main()
