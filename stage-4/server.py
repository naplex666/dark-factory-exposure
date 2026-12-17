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
ECOSYSTEMS = ("plain", "wren", "heron", "crane")
LONGEST_VERSION = 64


def max_recorded_day(state):
    m = int(state.get("day", 0) or 0)
    for scans in state.get("scans", {}).values():
        if isinstance(scans, list):
            for scan in scans:
                if isinstance(scan, dict) and "day" in scan:
                    m = max(m, int(scan["day"]))
    for changes in state.get("changes", {}).values():
        if isinstance(changes, list):
            for ch in changes:
                if isinstance(ch, dict) and "day" in ch:
                    m = max(m, int(ch["day"]))
    for plan in state.get("plans", {}).values():
        if isinstance(plan, dict) and "day" in plan:
            m = max(m, int(plan["day"]))
    for adv in state.get("advisories", {}).values():
        if isinstance(adv, dict):
            for k in ("published_day", "amended_day", "withdrawn_day", "exploited_day"):
                v = adv.get(k)
                if isinstance(v, int):
                    m = max(m, v)
    for rels in state.get("releases", {}).values():
        if isinstance(rels, list):
            for rel in rels:
                if isinstance(rel, dict) and "day" in rel:
                    m = max(m, int(rel["day"]))
    for spans in state.get("freezes", {}).values():
        if isinstance(spans, list):
            for span in spans:
                if isinstance(span, (list, tuple)) and len(span) == 2:
                    m = max(m, int(span[0]), int(span[1]))
    for acc in state.get("acceptances", []):
        if isinstance(acc, dict):
            for k in ("from", "until"):
                v = acc.get(k)
                if isinstance(v, int):
                    m = max(m, v)
    return m

def fresh_state():
    return {"teams": {}, "deployments": {}, "tokens": {}, "retired": [],
            "feed": None, "scanner": None, "ops": None, "releases": {},
            "advisories": {}, "scans": {}, "changes": {}, "exposures": {},
            "active": {}, "plans": {}, "yanks": {}, "freezes": {}, "day": 0,
            "journal": [], "acceptances": [], "history_floor": 0}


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
             "published_day", "exploited_day", "amended_day", "withdrawn_day")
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
        if (not exact(body, ("package", "version", "day"), ("ecosystem", "requires"))
                or not is_package(body["package"]) or not is_day(body["day"])): return False
        try:
            eco = parse_ecosystem(body.get("ecosystem"))
            version_order(eco, body["version"])
            if "requires" in body:
                reqs = body["requires"]
                if not isinstance(reqs, list) or len(reqs) > 10: return False
                seen = set()
                for item in reqs:
                    if (not isinstance(item, dict) or not exact(item, ("package", "range"))
                            or not is_package(item["package"])): return False
                    pkg = item["package"]
                    if pkg == body["package"] or pkg in seen: return False
                    seen.add(pkg)
                    rng = item["range"]
                    if not isinstance(rng, dict) or not exact(rng, ("introduced", "fixed")): return False
                    low, high = rng["introduced"], rng["fixed"]
                    low_t = version_order(eco, low) if low is not None else None
                    high_t = version_order(eco, high) if high is not None else None
                    if low_t is not None and high_t is not None and low_t >= high_t: return False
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
    if action == "exploited":
        if not exact(body, ("day",), ("since",)) or not is_day(body["day"]):
            return False
        if "since" in body and not is_day(body["since"]):
            return False
        return True
    if action == "plan":
        return exact(body, ("day", "slots")) and is_day(body["day"]) and is_int(body["slots"], 0, 1000)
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
    if action == "amendment":
        if not exact(body, ("day",), ("ranges", "severity")) or not is_day(body["day"]):
            return False
        if "ranges" not in body and "severity" not in body:
            return False
        if "severity" in body and not is_int(body["severity"], 0, 100):
            return False
        if "ranges" in body:
            ranges = body["ranges"]
            if not isinstance(ranges, list) or not 1 <= len(ranges) <= 10:
                return False
            try:
                # validate shape only; ecosystem-specific version validation happens in apply
                for item in ranges:
                    if not exact(item, ("introduced", "fixed")):
                        return False
                    low, high = item["introduced"], item["fixed"]
                    # version format checked in apply where ecosystem is known
                    if low is not None and (not isinstance(low, str)):
                        return False
                    if high is not None and (not isinstance(high, str)):
                        return False
            except Exception:
                return False
        return True
    if action == "withdrawal":
        return exact(body, ("day",)) and is_day(body["day"])
    if action == "acceptance":
        if not exact(body, ("deployment_id", "advisory_id", "until", "day")):
            return False
        if not is_id(body["deployment_id"]) or not is_id(body["advisory_id"]):
            return False
        if not is_day(body["day"]) or not is_day(body["until"]):
            return False
        if body["until"] < body["day"]:
            return False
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
        self.baseline = None
        self.instance_key = None
        self.idem = {}
        self.mutation_seq = 0
        self._summary_cache = None
        self._asof_cache = {}
        self.history_floor = 0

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
        c.execute("CREATE TABLE IF NOT EXISTS baseline_state (singleton INTEGER PRIMARY KEY CHECK(singleton=1), value TEXT NOT NULL)")
        c.execute("CREATE TABLE IF NOT EXISTS idempotency (caller TEXT NOT NULL, key TEXT NOT NULL, path TEXT NOT NULL, request TEXT NOT NULL, status INTEGER NOT NULL, response TEXT, PRIMARY KEY(caller,key))")
        c.execute("CREATE TABLE IF NOT EXISTS instance_key (singleton INTEGER PRIMARY KEY CHECK(singleton=1), value TEXT NOT NULL)")
        c.execute("CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY AUTOINCREMENT, payload TEXT NOT NULL)")
        c.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        initial = compact(fresh_state())
        c.execute("INSERT OR IGNORE INTO main_state VALUES (1,?)", (initial,))
        c.execute("INSERT OR IGNORE INTO baseline_state VALUES (1,?)", (initial,))
        c.execute("INSERT OR IGNORE INTO instance_key VALUES (1,?)", (secrets.token_hex(32),))
        self.state = json.loads(c.execute("SELECT value FROM main_state WHERE singleton=1").fetchone()[0])
        baseline_row = c.execute("SELECT value FROM baseline_state WHERE singleton=1").fetchone()
        self.baseline = json.loads(baseline_row[0]) if baseline_row else json.loads(compact(fresh_state()))
        self.instance_key = c.execute("SELECT value FROM instance_key WHERE singleton=1").fetchone()[0]
        floor_row = c.execute("SELECT value FROM meta WHERE key='history_floor'").fetchone()
        self.history_floor = int(floor_row[0]) if floor_row else 0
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
        for key, rels in state["releases"].items():
            for rel in rels:
                rel.setdefault("requires", [])
        for dep in state["deployments"].values():
            if dep["packages"]:
                dep["packages"] = {(pkg_key("plain", k) if "/" not in k else k): v
                                    for k, v in dep["packages"].items()}
        # Normalize scans (stage-1 imports store bare package names).
        for scans in state.get("scans", {}).values():
            for sc in scans:
                pkgs = sc.get("packages")
                if pkgs and any("/" not in k for k in pkgs):
                    sc["packages"] = {(pkg_key("plain", k) if "/" not in k else k): v
                                      for k, v in pkgs.items()}
        # Normalize baseline too (as_of reads use baseline deployments/scans).
        baseline = getattr(self, "baseline", None)
        if isinstance(baseline, dict):
            for dep in baseline.get("deployments", {}).values():
                pkgs = dep.get("packages")
                if pkgs and any("/" not in k for k in pkgs):
                    dep["packages"] = {(pkg_key("plain", k) if "/" not in k else k): v
                                      for k, v in pkgs.items()}
            for scans in baseline.get("scans", {}).values():
                for sc in scans:
                    pkgs = sc.get("packages")
                    if pkgs and any("/" not in k for k in pkgs):
                        sc["packages"] = {(pkg_key("plain", k) if "/" not in k else k): v
                                          for k, v in pkgs.items()}
        for adv in state["advisories"].values():
            if "ecosystem" not in adv:
                adv["ecosystem"] = "plain"
            adv.setdefault("amended_day", None)
            adv.setdefault("withdrawn_day", None)
        state.setdefault("yanks", {})
        state.setdefault("freezes", {})
        state.setdefault("acceptances", [])
        if not isinstance(state.get("journal"), list):
            state["journal"] = []
        # normalize journal seq/day/op presence lightly (keep as-is otherwise)
        norm_journal = []
        for i, entry in enumerate(state["journal"], 1):
            if isinstance(entry, dict):
                e = dict(entry)
                e.setdefault("seq", i)
                norm_journal.append(e)
        state["journal"] = norm_journal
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

        self.acceptances_by_pair = {}
        for acc in state.get("acceptances", []):
            pair = (acc["deployment_id"], acc["advisory_id"])
            self.acceptances_by_pair.setdefault(pair, []).append((acc["from"], acc["until"]))
        self.retired_set = set(state["retired"])
        self.owner_token = {owner: tok for tok, owner in state["tokens"].items()}
        self.mutation_seq += 1
        self._summary_cache = None
        self._asof_cache = {}

    def record_journal(self, ev, day):
        journal = self.state.setdefault("journal", [])
        seq = (journal[-1]["seq"] + 1) if journal else 1
        entry = {"seq": seq, "day": day, "op": ev.get("op")}
        # keep full event payload for replay/fidelity
        for k, v in ev.items():
            if k not in entry:
                entry[k] = v
        journal.append(entry)
        return entry

    def snapshot_at(self, as_of, known=None):
        """Replay journal on top of baseline to compute state at end of as_of (or last moment if None).
        If known is given, only include requests accepted before the first accepted request whose day > known."""
        key = (as_of if as_of is not None else "__current__", known)
        cached = self._asof_cache.get(key)
        if cached is not None:
            return cached
        base = json.loads(compact(self.baseline))
        tmp = Store.__new__(Store)
        tmp.lock = threading.RLock()
        tmp.conn = None
        tmp.db_path = None
        tmp.state = base
        tmp.baseline = json.loads(compact(base))
        tmp.instance_key = self.instance_key
        tmp.idem = {}
        tmp.mutation_seq = 0
        tmp._summary_cache = None
        tmp._asof_cache = {}
        tmp.history_floor = self.history_floor
        tmp.rebuild_indexes()
        journal = self.state.get("journal", [])
        if known is not None:
            cutoff = len(journal)
            for i, entry in enumerate(journal):
                if int(entry.get("day", 0)) > int(known):
                    cutoff = i
                    break
            journal = journal[:cutoff]
        for entry in sorted(journal, key=lambda e: (int(e.get("day", 0)), int(e.get("seq", 0)))):
            effective_day = int(entry.get("day", 0))
            if entry.get("op") == "exploited" and entry.get("since") is not None:
                # request day is acceptance day; since is the effective exploitation day
                effective_day = int(entry["since"])
            if as_of is None or effective_day <= int(as_of):
                tmp.replay_event(entry, record_journal=False)
        self._asof_cache[key] = tmp
        return tmp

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

    def apply_acceptance(self, acc):
        self.state.setdefault("acceptances", []).append(acc)
        pair = (acc["deployment_id"], acc["advisory_id"])
        self.acceptances_by_pair.setdefault(pair, []).append((acc["from"], acc["until"]))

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
                advisory = state["advisories"][advisory_id]
                if advisory.get("withdrawn_day") is not None:
                    continue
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

    def apply_release(self, key, version, day, requires=None):
        eco = pkg_eco(key)
        vt = version_order(eco, version)
        rmap = self.release_lookup.setdefault(key, {})
        rmap[vt] = day
        srels = self.sorted_releases.setdefault(key, [])
        rels = self.state["releases"].setdefault(key, [])
        idx = bisect.bisect_left(srels, vt, key=lambda entry: entry[0])
        reqs = [] if requires is None else requires
        srels.insert(idx, (vt, version, day))
        rels.insert(idx, {"version": version, "day": day, "requires": reqs})

    def apply_advisory(self, body):
        advisory_id = body["advisory_id"]
        eco = parse_ecosystem(body.get("ecosystem"))
        key = pkg_key(eco, body["package"])
        self.state["advisories"][advisory_id] = {
            "advisory_id": advisory_id, "ecosystem": eco, "package": body["package"],
            "ranges": body["ranges"], "severity": body["severity"], "likelihood": body["likelihood"],
            "published_day": body["day"], "exploited_day": None,
            "amended_day": None, "withdrawn_day": None}
        self.advisories_by_pkg.setdefault(key, []).append(advisory_id)
        self.advisory_ranges[advisory_id] = parse_ranges(body["ranges"], eco)
        self.refresh_for_advisory(advisory_id, body["day"])

    def apply_exploited(self, advisory_id, day, since=None):
        advisory = self.state["advisories"][advisory_id]
        advisory["exploited_day"] = since if since is not None else day

    def reeval_advisory(self, advisory_id, day):
        advisory = self.state["advisories"][advisory_id]
        key = pkg_key(advisory["ecosystem"], advisory["package"])
        adv_ranges = self.advisory_ranges.get(advisory_id, [])
        withdrawn = advisory.get("withdrawn_day") is not None
        for dep_id in self.pkg_deployments.get(key, ()):
            vt = self.dep_pkg_tuples[dep_id].get(key)
            covered = (not withdrawn) and vt is not None and in_ranges_tuples(vt, adv_ranges)
            active_dep = self.active_by_dep.get(dep_id, {})
            exp_id = active_dep.get(advisory_id)
            if covered:
                version = self.state["deployments"][dep_id]["packages"][key]
                if exp_id is None:
                    self.open_exposure(dep_id, advisory_id, version, day)
                else:
                    self.state["exposures"][exp_id]["version"] = version
            else:
                if exp_id is not None:
                    self.state["exposures"][exp_id]["closed_day"] = day
                    pair = dep_id + "/" + advisory_id
                    if pair in self.state["active"]:
                        del self.state["active"][pair]
                    if advisory_id in active_dep:
                        del active_dep[advisory_id]

    def apply_amendment(self, advisory_id, day, ranges=None, severity=None):
        advisory = self.state["advisories"][advisory_id]
        eco = advisory["ecosystem"]
        if ranges is not None:
            advisory["ranges"] = ranges
            self.advisory_ranges[advisory_id] = parse_ranges(ranges, eco)
        if severity is not None:
            advisory["severity"] = severity
        advisory["amended_day"] = day
        # severity change affects fix_by for open exposures of this advisory
        if severity is not None:
            for exp in self.state["exposures"].values():
                if exp["advisory_id"] == advisory_id and exp["closed_day"] is None:
                    exp["fix_by"] = exp["opened_day"] + due_offset(advisory["severity"])
        self.reeval_advisory(advisory_id, day)

    def apply_withdrawal(self, advisory_id, day):
        advisory = self.state["advisories"][advisory_id]
        advisory["withdrawn_day"] = day
        self.reeval_advisory(advisory_id, day)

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

    def replay_event(self, ev, record_journal=True):
        op = ev["op"]
        if op == "release":
            self.apply_release(ev["package"], ev["version"], ev["day"], ev.get("requires"))
            day = ev["day"]
        elif op == "advisory":
            self.apply_advisory(ev["body"])
            day = ev["body"]["day"]
        elif op == "exploited":
            self.apply_exploited(ev["advisory_id"], ev["day"], ev.get("since"))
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
        elif op == "yank":
            self.apply_yank(ev["package"], ev["version"], ev["day"])
            day = ev["day"]
        elif op == "freeze":
            self.apply_freeze(ev["deployment_id"], ev["from"], ev["until"])
            day = ev["day"]
        elif op == "amendment":
            self.apply_amendment(ev["advisory_id"], ev["day"], ev.get("ranges"), ev.get("severity"))
            day = ev["day"]
        elif op == "withdrawal":
            self.apply_withdrawal(ev["advisory_id"], ev["day"])
            day = ev["day"]
        elif op == "acceptance":
            self.apply_acceptance({"deployment_id": ev["deployment_id"], "advisory_id": ev["advisory_id"],
                                   "from": ev["from"], "until": ev["until"]})
            day = ev["day"]
        else:
            raise ValueError(f"unknown event op: {op}")
        self.state["day"] = max(self.state["day"], day)
        if record_journal:
            self.record_journal(ev, day)
        self.mutation_seq += 1
        self._summary_cache = None
        self._asof_cache = {}


STORE = Store()


DASHBOARD_HTML = """<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Exposure dashboard</title>
<style>
body { font-family: sans-serif; margin: 2rem; }
.row { border-top: 1px solid #ddd; padding: .25rem 0; }
.row span { margin-right: 1rem; }
#dashboard-error { color: #b00020; font-weight: bold; }
</style></head>
<body>
<h1>Exposure dashboard</h1>
<label>Ops token: <input type="text" data-testid="dashboard-token" placeholder="ops-token"></label>
<button data-testid="dashboard-open">Open</button>
<button data-testid="dashboard-refresh">Refresh</button>
<div id="dashboard-error" data-testid="dashboard-error" role="alert" hidden></div>

<section id="summary-section" hidden>
<h2>Summary</h2>
<div>Day: <span data-testid="summary-day"></span></div>
<div>Open exposures: <span data-testid="summary-open-exposures"></span></div>
<div>Overdue: <span data-testid="summary-overdue"></span></div>
<div>Exploited open: <span data-testid="summary-exploited-open"></span></div>
<div>Risk: <span data-testid="summary-risk"></span></div>
</section>

<section id="exposures-section" hidden>
<h2>Exposures</h2>
<label>Ecosystem:
<select data-testid="exposures-ecosystem">
<option value=""></option>
<option value="plain">plain</option>
<option value="wren">wren</option>
<option value="heron">heron</option>
<option value="crane">crane</option>
</select>
</label>
<div data-testid="exposures"></div>
</section>

<script>
(() => {
  const byTestId = (id) => document.querySelector('[data-testid="' + id + '"]');
  const summarySection = document.getElementById("summary-section");
  const exposuresSection = document.getElementById("exposures-section");
  let opened = false;

  function showError(message) {
    opened = false;
    const error = byTestId("dashboard-error");
    error.textContent = message;
    error.hidden = false;
    summarySection.hidden = true;
    exposuresSection.hidden = true;
  }

  function fillSummary(summary) {
    const fields = [
      ["day", summary.day],
      ["open-exposures", summary.open_exposures],
      ["overdue", summary.overdue],
      ["exploited-open", summary.exploited_open],
      ["risk", summary.risk],
    ];
    for (const [name, value] of fields) {
      byTestId("summary-" + name).textContent = String(value);
    }
  }

  function addCell(row, testId, text) {
    const cell = document.createElement("span");
    cell.setAttribute("data-testid", testId);
    cell.textContent = text;
    row.appendChild(cell);
  }

  function fillExposures(rows) {
    const container = byTestId("exposures");
    container.textContent = "";
    for (const exposure of rows) {
      const base = "exposure-" + exposure.deployment_id + "/" + exposure.advisory_id;
      const row = document.createElement("div");
      row.className = "row";
      row.setAttribute("data-testid", base);
      addCell(row, base + "-package", exposure.ecosystem + " " + exposure.package);
      addCell(row, base + "-version", exposure.version);
      addCell(row, base + "-due", String(exposure.fix_by));
      addCell(row, base + "-state",
              exposure.exploited ? "exploited" : exposure.overdue ? "overdue" : "open");
      container.appendChild(row);
    }
  }

  async function readFleet() {
    const token = byTestId("dashboard-token").value;
    const ecosystem = byTestId("exposures-ecosystem").value;
    const headers = {"Authorization": "Bearer " + token};
    let query = "/exposures?limit=50";
    if (ecosystem) query += "&ecosystem=" + encodeURIComponent(ecosystem);
    try {
      const [summaryResponse, exposuresResponse] = await Promise.all([
        fetch("/summary", {headers}),
        fetch(query, {headers}),
      ]);
      if (summaryResponse.status === 401 || exposuresResponse.status === 401) {
        showError("Invalid ops token");
        return;
      }
      if (!summaryResponse.ok || !exposuresResponse.ok) {
        showError("Request failed (" + summaryResponse.status + "/" + exposuresResponse.status + ")");
        return;
      }
      const summary = await summaryResponse.json();
      const exposures = await exposuresResponse.json();
      fillSummary(summary);
      fillExposures(exposures.exposures);
      byTestId("dashboard-error").hidden = true;
      summarySection.hidden = false;
      exposuresSection.hidden = false;
      opened = true;
    } catch (error) {
      showError("Could not reach the service");
    }
  }

  byTestId("dashboard-open").addEventListener("click", readFleet);
  byTestId("dashboard-refresh").addEventListener("click", readFleet);
  byTestId("exposures-ecosystem").addEventListener("change", () => {
    if (opened) readFleet();
  });
})();
</script>
</body></html>
"""


class Service:
    def __init__(self, store):
        self.store = store

    def view_service(self, store):
        return Service(store)

    def request(self, method, path, query, headers, raw_body):
        if path == "/health" and method == "GET":
            return 200, {"status": "ok"}
        store = self.store
        with store.lock:
            store.ensure_loaded()
            if path.startswith("/_test/"):
                return self.test_route(method, path, raw_body)
            # Dashboard GET: return the operations page without auth check
            if path == "/dashboard" and method == "GET":
                return 200, DASHBOARD_HTML.encode()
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
            idem = method == "POST" and action in {"release", "advisory", "exploited", "scan", "change", "token", "plan", "yank", "freeze", "amendment", "withdrawal", "acceptance"}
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
            if action == "freeze":
                dep_id = body["deployment_id"]
                if dep_id not in state["deployments"]:
                    return failure("not_found", 404)
                if role == "team" and state["deployments"][dep_id]["team_id"] != caller[5:]:
                    return failure("not_found", 404)
            old_state_day = state["day"]
            event = None
            if body is not None:
                bday = body.get("day", 0)
                if action == "scan":
                    stale = bday < state["day"] - 14 or bday < store.history_floor
                else:
                    stale = bday < state["day"]
                if stale:
                    status, payload = failure("stale_time", 409)
                else:
                    status, payload, event = self.apply(action, path_id, body, query, role, caller)
            else:
                status, payload, event = self.apply(action, path_id, body, query, role, caller)
            if status in (200, 201, 204) and event is not None:
                # record accepted state-changing request in the domain journal
                day = body.get("day", state["day"]) if isinstance(body, dict) else state["day"]
                if "day" in event:
                    day = event["day"]
                elif isinstance(event.get("body"), dict) and "day" in event["body"]:
                    day = event["body"]["day"]
                elif isinstance(event.get("plan"), dict) and "day" in event["plan"]:
                    day = event["plan"]["day"]
                store.record_journal(event, day)
            if status in (200, 201) and body is not None and "day" in body:
                state["day"] = max(state["day"], body["day"])
                store.mutation_seq += 1
                store._summary_cache = None
                store._asof_cache = {}
            # Late scan: replay in canonical (day,seq) order so live state is correct.
            if event is not None and action == "scan" and body is not None and body.get("day", 0) < old_state_day:
                saved_journal = list(store.state.get("journal", []))
                store._asof_cache = {}
                snap = store.snapshot_at(None)
                store.state = snap.state
                store.state["journal"] = saved_journal
                store.rebuild_indexes()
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
        if method == "POST" and len(parts) == 4 and parts[1] == "advisories" and parts[3] == "amendments": return "amendment", parts[2]
        if method == "POST" and len(parts) == 4 and parts[1] == "advisories" and parts[3] == "withdrawal": return "withdrawal", parts[2]
        if method == "GET" and len(parts) == 3 and parts[1] == "advisories": return "read_advisory", parts[2]
        if method == "POST" and len(parts) == 4 and parts[1] == "deployments" and parts[3] == "scans": return "scan", parts[2]
        if method == "POST" and len(parts) == 4 and parts[1] == "deployments" and parts[3] == "changes": return "change", parts[2]
        if method == "GET" and len(parts) == 3 and parts[1] == "deployments": return "read_deployment", parts[2]
        if method == "POST" and path == "/tokens": return "token", None
        if method == "POST" and path == "/plans": return "plan", None
        if method == "POST" and path == "/yanks": return "yank", None
        if method == "POST" and path == "/freezes": return "freeze", None
        if method == "POST" and path == "/acceptances": return "acceptance", None
        if method == "GET" and path == "/exposures": return "read_exposures", None
        if method == "GET" and path == "/summary": return "read_summary", None
        return None

    def allowed(self, role, action):
        if role == "feed": return action in {"release", "advisory", "exploited", "yank", "amendment", "withdrawal"}
        if role == "scanner": return action == "scan"
        if role == "ops": return action in {"read_advisory", "read_deployment", "read_exposures", "read_summary", "change", "token", "plan", "freeze", "acceptance"}
        if role == "team": return action in {"read_deployment", "read_exposures", "freeze", "acceptance"}
        return False

    def path_state_error(self, state, role, caller, action, path_id):
        if action in {"exploited", "read_advisory", "amendment", "withdrawal"}:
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
                    c.execute("UPDATE baseline_state SET value=? WHERE singleton=1", (compact(new_state),))
                    c.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('history_floor','0')")
                    c.execute("DELETE FROM events")
                    c.execute("DELETE FROM idempotency")
                    c.execute("COMMIT")
                except BaseException:
                    try: c.execute("ROLLBACK")
                    except sqlite3.Error: pass
                    store.conn = None
                    raise
                store.state = new_state
                store.baseline = json.loads(compact(new_state))
                store.history_floor = 0
                store.idem = {}
                store.rebuild_indexes()
                return 204, None
            # Stage-3 (or older) export has no journal; stage-4 export carries one.
            # Detect before validate_import, which normalizes missing journal to [].
            raw_journal = (body.get("state") or {}).get("journal")
            is_legacy_import = not isinstance(raw_journal, list)
            if not self.validate_import(body):
                return failure("validation_failed", 422)
            new_state = body["state"]
            if is_legacy_import:
                floor = max_recorded_day(new_state)
            else:
                floor = int(new_state.get("history_floor", 0) or 0)
            new_state["history_floor"] = int(floor)
            new_idem = {}
            idem_rows = []
            for row in body["idempotency"]:
                resp_str = compact(row[5]) if row[5] is not None else None
                idem_rows.append((row[0], row[1], row[2], row[3], row[4], resp_str))
                new_idem[(row[0], row[1])] = (row[2], row[3], row[4], row[5], resp_str)
            try:
                c.execute("BEGIN IMMEDIATE")
                c.execute("UPDATE main_state SET value=? WHERE singleton=1", (compact(new_state),))
                c.execute("UPDATE baseline_state SET value=? WHERE singleton=1", (compact(new_state),))
                c.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('history_floor',?)", (str(int(floor)),))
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
            store.baseline = json.loads(compact(new_state))
            store.history_floor = int(floor)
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
        # Accept stage-1/2/3 exports (missing yanks/freezes/journal/acceptances/history_floor).
        allowed_missing = {"yanks", "freezes", "journal", "acceptances", "history_floor"}
        if not (required - allowed_missing <= set(state) <= required):
            return False
        if not isinstance(state["deployments"], dict) or not isinstance(state["advisories"], dict) or not is_day(state["day"]):
            return False
        if not isinstance(state["tokens"], dict) or not isinstance(state["exposures"], dict) or not isinstance(state["plans"], dict):
            return False
        # Normalize older shaped state.
        state.setdefault("yanks", {})
        state.setdefault("freezes", {})
        state.setdefault("acceptances", [])
        if not isinstance(state.get("journal"), list):
            state["journal"] = []
        if not is_int(state.get("history_floor"), 0, 10**9):
            state["history_floor"] = 0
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
            if set(query) - {"as_of"} or any(len(values) != 1 for values in query.values()):
                return 422, {"error":{"code":"validation_failed","message":"validation failed"}}, None
            as_of = None
            if "as_of" in query:
                raw = query["as_of"][0]
                if raw is None or not re.fullmatch(r"0|[1-9][0-9]*", raw):
                    return 422, {"error":{"code":"validation_failed","message":"validation failed"}}, None
                as_of = int(raw)
                if as_of > state["day"] or as_of < store.history_floor:
                    return 422, {"error":{"code":"validation_failed","message":"validation failed"}}, None
            view = store.snapshot_at(as_of)
            return 200, {"deployment": self.view_service(view).public_deployment_at(path_id, None)}, None
        if action == "read_advisory":
            return 200, {"advisory": public_advisory(state["advisories"][path_id])}, None
        if action == "read_exposures":
            st, pl = self.list_exposures(query, role, caller, store=store)
            return st, pl, None
        if action == "read_summary":
            if set(query) - {"as_of", "known"} or any(len(values) != 1 for values in query.values()):
                return 422, {"error":{"code":"validation_failed","message":"validation failed"}}, None
            as_of = None
            if "as_of" in query:
                raw = query["as_of"][0]
                if not re.fullmatch(r"0|[1-9][0-9]*", raw):
                    return 422, {"error":{"code":"validation_failed","message":"validation failed"}}, None
                as_of = int(raw)
                if as_of > state["day"] or as_of < store.history_floor:
                    return 422, {"error":{"code":"validation_failed","message":"validation failed"}}, None
            known = None
            if "known" in query:
                if as_of is None:
                    return 422, {"error":{"code":"validation_failed","message":"validation failed"}}, None
                raw = query["known"][0]
                if not re.fullmatch(r"0|[1-9][0-9]*", raw):
                    return 422, {"error":{"code":"validation_failed","message":"validation failed"}}, None
                known = int(raw)
                if known < as_of or known > state["day"] or known < store.history_floor:
                    return 422, {"error":{"code":"validation_failed","message":"validation failed"}}, None
            view = store.snapshot_at(as_of, known)
            return 200, self.view_service(view)._summary_view(as_of), None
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
            requires = body.get("requires", [])
            store.apply_release(key, ver, day, requires)
            return 201, {"release": {"ecosystem": eco, "package": pkg,
                                     "version": ver, "day": day,
                                     "requires": requires}}, {
                "op": "release", "package": key, "version": ver, "day": day,
                "requires": requires}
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
            if advisory.get("withdrawn_day") is not None:
                st, pl = failure("withdrawn", 409)
                return st, pl, None
            if advisory["exploited_day"] is not None:
                st, pl = failure("already_exploited", 409)
                return st, pl, None
            since = body.get("since")
            if since is not None and since > day:
                return 422, {"error":{"code":"validation_failed","message":"validation failed"}}, None
            if since is not None and since < advisory["published_day"]:
                st, pl = failure("before_publication", 409)
                return st, pl, None
            store.apply_exploited(path_id, day, since)
            ev = {"op": "exploited", "advisory_id": path_id, "day": day}
            if since is not None:
                ev["since"] = since
            return 200, {"advisory": public_advisory(advisory)}, ev
        if action == "amendment":
            advisory = state["advisories"][path_id]
            if advisory.get("withdrawn_day") is not None:
                st, pl = failure("withdrawn", 409)
                return st, pl, None
            ranges = body.get("ranges")
            severity = body.get("severity")
            if ranges is None and severity is None:
                return 422, {"error":{"code":"validation_failed","message":"validation failed"}}, None
            eco = advisory["ecosystem"]
            if severity is not None and not is_int(severity, 0, 100):
                return 422, {"error":{"code":"validation_failed","message":"validation failed"}}, None
            if ranges is not None:
                if not isinstance(ranges, list) or not 1 <= len(ranges) <= 10:
                    return 422, {"error":{"code":"validation_failed","message":"validation failed"}}, None
                try:
                    for item in ranges:
                        if not exact(item, ("introduced", "fixed")):
                            raise ValueError("bad")
                        low, high = item["introduced"], item["fixed"]
                        low_t = version_order(eco, low) if low is not None else None
                        high_t = version_order(eco, high) if high is not None else None
                        if low_t is not None and high_t is not None and low_t >= high_t:
                            raise ValueError("bad")
                except (ValueError, TypeError):
                    return 422, {"error":{"code":"validation_failed","message":"validation failed"}}, None
            store.apply_amendment(path_id, day, ranges, severity)
            ev = {"op": "amendment", "advisory_id": path_id, "day": day}
            if ranges is not None:
                ev["ranges"] = ranges
            if severity is not None:
                ev["severity"] = severity
            return 200, {"advisory": public_advisory(advisory)}, ev
        if action == "withdrawal":
            advisory = state["advisories"][path_id]
            if advisory.get("withdrawn_day") is not None:
                st, pl = failure("withdrawn", 409)
                return st, pl, None
            store.apply_withdrawal(path_id, day)
            return 200, {"advisory": public_advisory(advisory)}, {
                "op": "withdrawal", "advisory_id": path_id, "day": day}
        if action == "acceptance":
            dep_id = body["deployment_id"]
            advisory_id = body["advisory_id"]
            if dep_id not in state["deployments"]:
                st, pl = failure("not_found", 404)
                return st, pl, None
            if role == "team" and state["deployments"][dep_id]["team_id"] != caller[5:]:
                st, pl = failure("not_found", 404)
                return st, pl, None
            active_dep = store.active_by_dep.get(dep_id, {})
            if advisory_id not in active_dep:
                st, pl = failure("not_exposed", 409)
                return st, pl, None
            acc = {"deployment_id": dep_id, "advisory_id": advisory_id,
                   "from": body["day"], "until": body["until"]}
            store.apply_acceptance(acc)
            return 201, {"acceptance": acc}, {
                "op": "acceptance", "deployment_id": dep_id,
                "advisory_id": advisory_id, "from": body["day"],
                "until": body["until"], "day": body["day"]}
        if action == "acceptance":
            dep_id = body["deployment_id"]
            advisory_id = body["advisory_id"]
            if dep_id not in state["deployments"]:
                st, pl = failure("not_found", 404)
                return st, pl, None
            if role == "team" and state["deployments"][dep_id]["team_id"] != caller[5:]:
                st, pl = failure("not_found", 404)
                return st, pl, None
            active_dep = store.active_by_dep.get(dep_id, {})
            if advisory_id not in active_dep:
                st, pl = failure("not_exposed", 409)
                return st, pl, None
            acc = {"deployment_id": dep_id, "advisory_id": advisory_id,
                   "from": body["day"], "until": body["until"]}
            store.apply_acceptance(acc)
            return 201, {"acceptance": acc}, {
                "op": "acceptance", "deployment_id": dep_id,
                "advisory_id": advisory_id, "from": body["day"],
                "until": body["until"], "day": body["day"]}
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
            target = version_order(eco, version)
            # Resolve to the released version as it was released (same version, not same text).
            released_version = None
            for vt, vs, _rday in store.sorted_releases.get(key, []):
                if vt == target:
                    released_version = vs
                    break
            if released_version is None:
                return 409, {"error": {"code": "unknown_release", "message": "unknown release"}}, None
            # Check if version is already yanked (same version).
            if target in store.yanked_orders.get(key, set()):
                return 409, {"error": {"code": "already_yanked", "message": "already yanked"}}, None
            # Apply the yank
            store.apply_yank(key, released_version, day)
            # Build yank response per spec shape: {"yank":{ecosystem,package,version,day}}
            yank_response = {
                "yank": {
                    "ecosystem": eco,
                    "package": body["package"],
                    "version": released_version,
                    "day": day
                }
            }
            return 200, yank_response, {
                "op": "yank", "package": key, "version": released_version, "day": day,
                "ecosystem": eco, "name": body["package"]}
        if action == "freeze":
            store.apply_freeze(body["deployment_id"], body["from"], body["until"])
            return 201, {"freeze": body}, {
                "op": "freeze", "deployment_id": body["deployment_id"],
                "from": body["from"], "until": body["until"], "day": body["day"]}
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

    def reqs_for(self, key, vt):
        cache = getattr(self, "_reqs_cache", None)
        if cache is None:
            cache = {}
            self._reqs_cache = cache
        ck = (key, vt)
        if ck in cache:
            return cache[ck]
        eco = pkg_eco(key)
        for entry in self.store.state["releases"].get(key, []):
            try:
                if version_order(eco, entry["version"]) == vt:
                    res = entry.get("requires", [])
                    cache[ck] = res
                    return res
            except (ValueError, TypeError):
                continue
        cache[ck] = []
        return []

    def req_holds(self, eco, req_range, target_vt):
        cache = getattr(self, "_range_cache", None)
        if cache is None:
            cache = {}
            self._range_cache = cache
        rk = (eco, req_range)
        bounds = cache.get(rk)
        if bounds is None:
            bounds = parse_ranges([req_range], eco)[0]
            cache[rk] = bounds
        low, high = bounds
        return (low is None or target_vt >= low) and (high is None or target_vt < high)

    def rule3_ok(self, dep_id, upgrades):
        """Rule 3: for this deployment, upgrades {key:(vt,vs)} are allowed together."""
        cache = getattr(self, "_rule3_cache", None)
        if cache is None:
            cache = {}
            self._rule3_cache = cache
        ck = (dep_id, tuple(sorted((k, v[0]) for k, v in upgrades.items())))
        cached = cache.get(ck)
        if cached is not None:
            return cached
        store = self.store
        dep = store.state["deployments"][dep_id]
        running = dep["packages"]  # key -> version_str
        final = {}
        for key, ver in running.items():
            if key in upgrades:
                final[key] = upgrades[key][0]
            else:
                try:
                    final[key] = store.dep_pkg_tuples[dep_id][key]
                except Exception:
                    try:
                        final[key] = version_order(pkg_eco(key), ver)
                    except (ValueError, TypeError):
                        cache[ck] = False
                        return False
        upgraded_keys = set(upgrades.keys())
        # requirements of upgraded packages must hold
        for key in upgraded_keys:
            vt, _vs = upgrades[key]
            eco = pkg_eco(key)
            for req in self.reqs_for(key, vt):
                target_key = pkg_key(eco, req["package"])
                if target_key not in final:
                    cache[ck] = False
                    return False
                try:
                    if not self.req_holds(eco, req["range"], final[target_key]):
                        cache[ck] = False
                        return False
                except (ValueError, TypeError):
                    cache[ck] = False
                    return False
        # requirements on upgraded packages must hold
        for key in running.keys():
            if key in upgraded_keys:
                continue
            eco = pkg_eco(key)
            cur_vt = final[key]
            for req in self.reqs_for(key, cur_vt):
                target_key = pkg_key(eco, req["package"])
                if target_key not in upgraded_keys:
                    continue
                if target_key not in final:
                    cache[ck] = False
                    return False
                try:
                    if not self.req_holds(eco, req["range"], final[target_key]):
                        cache[ck] = False
                        return False
                except (ValueError, TypeError):
                    cache[ck] = False
                    return False
        cache[ck] = True
        return True

    def via_for_deployment(self, dep_id, running=None):
        store = self.store
        if running is None:
            running = store.state["deployments"][dep_id]["packages"]
        # build requirement edges: key -> list of required keys that are running
        edges = {}
        required_by_other = set()
        for key, ver in running.items():
            eco = pkg_eco(key)
            try:
                vt = version_order(eco, ver)
            except (ValueError, TypeError):
                edges[key] = []
                continue
            reqs = None
            for entry in store.state["releases"].get(key, []):
                try:
                    if version_order(eco, entry["version"]) == vt:
                        reqs = entry.get("requires", [])
                        break
                except (ValueError, TypeError):
                    continue
            if reqs is None:
                reqs = []
            targets = []
            for req in reqs:
                target = pkg_key(eco, req["package"])
                if target in running:
                    targets.append(target)
            edges[key] = targets
            for t in targets:
                required_by_other.add(t)
        # top-level: running packages not required by any other running package
        top_levels = [k for k in running.keys() if k not in required_by_other]
        # BFS/DFS from each top-level to mark reachable packages
        reaches = {k: set() for k in running.keys()}
        for tl in top_levels:
            tl_name = pkg_name(tl)
            seen = set()
            stack = [tl]
            while stack:
                cur = stack.pop()
                if cur in seen:
                    continue
                seen.add(cur)
                reaches.setdefault(cur, set()).add(tl_name)
                for nxt in edges.get(cur, []):
                    if nxt not in seen:
                        stack.append(nxt)
        return {key: sorted(reaches.get(key, set())) for key in running.keys()}

    def public_deployment_at(self, dep_id, as_of=None):
        store = self.store
        dep = store.state["deployments"][dep_id]
        if as_of is None:
            return public_deployment(dep_id, dep)
        base_dep = (store.baseline.get("deployments") or {}).get(dep_id, dep)
        criticality = base_dep["criticality"]
        windows = list(base_dep["windows"])
        for ch in store.state.get("changes", {}).get(dep_id, []):
            if ch["day"] <= as_of:
                if "criticality" in ch:
                    criticality = ch["criticality"]
                if "windows" in ch:
                    windows = list(ch["windows"])
        packages = {}
        last_scan_day = None
        for sc in store.state.get("scans", {}).get(dep_id, []):
            if sc["day"] <= as_of:
                packages = sc["packages"]
                last_scan_day = sc["day"]
        return {"deployment_id": dep_id, "team_id": dep["team_id"],
                "criticality": criticality, "windows": windows,
                "packages": [{"ecosystem": pkg_eco(p), "package": pkg_name(p),
                               "version": packages[p]}
                              for p in sorted(packages)],
                "last_scan_day": last_scan_day}

    def running_at(self, dep_id, as_of):
        packages = {}
        for sc in self.store.state.get("scans", {}).get(dep_id, []):
            if sc["day"] <= as_of:
                packages = sc["packages"]
        return packages

    def criticality_at(self, dep_id, as_of):
        store = self.store
        dep = store.state["deployments"][dep_id]
        base_dep = (store.baseline.get("deployments") or {}).get(dep_id, dep)
        criticality = base_dep["criticality"]
        for ch in store.state.get("changes", {}).get(dep_id, []):
            if ch["day"] <= as_of and "criticality" in ch:
                criticality = ch["criticality"]
        return criticality

    def accepted_until(self, dep_id, advisory_id, day):
        best = None
        for frm, until in self.store.acceptances_by_pair.get((dep_id, advisory_id), ()):
            if frm <= day <= until:
                if best is None or until > best:
                    best = until
        return best

    def is_accepted(self, dep_id, advisory_id, day):
        return self.accepted_until(dep_id, advisory_id, day) is not None

    def list_exposures(self, query, role, caller, store=None):
        store = self.store if store is None else store
        state = store.state
        allowed = {"deployment_id", "limit", "after", "ecosystem", "as_of", "known"}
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
        # as_of checked after limit and after
        as_of = None
        if "as_of" in query:
            raw = query["as_of"][0]
            if not re.fullmatch(r"0|[1-9][0-9]*", raw):
                return failure("validation_failed", 422)
            as_of = int(raw)
            if as_of > state["day"] or as_of < store.history_floor:
                return failure("validation_failed", 422)
        known = None
        if "known" in query:
            if as_of is None:
                return failure("validation_failed", 422)
            raw = query["known"][0]
            if not re.fullmatch(r"0|[1-9][0-9]*", raw):
                return failure("validation_failed", 422)
            known = int(raw)
            if known < as_of or known > state["day"] or known < store.history_floor:
                return failure("validation_failed", 422)
        # Compute from journal-derived snapshot (last moment at as_of, optionally truncated by known).
        view = store.snapshot_at(as_of, known)
        return self.view_service(view)._list_exposures_view(query, role, caller, as_of, dep_filter, after_dep, after_adv, eco_filter, limit)

    def _list_exposures_view(self, query, role, caller, as_of, dep_filter, after_dep, after_adv, eco_filter, limit):
        store = self.store
        state = store.state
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
        cur_day = state["day"] if as_of is None else as_of
        exposures = state["exposures"]
        advisories = state["advisories"]
        for dep_id in dep_ids[start_idx:]:
            active_dep = store.active_by_dep.get(dep_id)
            if not active_dep:
                continue
            via_map = None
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
                if via_map is None:
                    via_map = self.via_for_deployment(dep_id)
                key = pkg_key(eco, item["package"])
                version = item["version"]
                # for as_of reads, version/via reflect the moment; snapshot already has that.
                # but version in exposure record is the "current" version at open/update time;
                # for current view of snapshot this is correct. For historical correctness when
                # the deployment package changed after open but before close, the exposure's
                # version field was updated by refresh_for_deployment - and snapshot replay
                # includes those updates, so item["version"] is right for the snapshot moment.
                if as_of is not None:
                    # ensure version matches what deployment ran at as_of (snapshot reflects it)
                    running = state["deployments"][dep_id]["packages"]
                    if key in running:
                        version = running[key]
                fix_by = item["opened_day"] + due_offset(advisory["severity"])
                acc_until = self.accepted_until(dep_id, advisory_id, cur_day)
                rows.append({
                    "deployment_id": dep_id, "advisory_id": advisory_id,
                    "ecosystem": eco, "package": item["package"],
                    "version": version, "via": via_map.get(key, []),
                    "opened_day": item["opened_day"], "fix_by": fix_by,
                    "exploited": advisory["exploited_day"] is not None,
                    "overdue": (cur_day > fix_by) and acc_until is None,
                    "accepted_until": acc_until})
            if has_more:
                break
        return 200, {"exposures": rows, "has_more": has_more}

    def summary(self, as_of=None):
        store = self.store
        # For stage 4 reads are computed from journal snapshot.
        if as_of is None:
            # current = last moment
            view = store.snapshot_at(None)
            return self.view_service(view)._summary_view(None)
        view = store.snapshot_at(as_of)
        return self.view_service(view)._summary_view(as_of)

    def _summary_view(self, as_of):
        store = self.store
        state = store.state
        cur_day = state["day"] if as_of is None else as_of
        # current view of snapshot: active exposures are exactly the open ones at this moment
        exposures = state["exposures"]
        advisories = state["advisories"]
        deployments = state["deployments"]
        overdue = exploited = risk = open_count = 0
        for dep_id in store.sorted_dep_ids:
            active_dep = store.active_by_dep.get(dep_id, {})
            for advisory_id in sorted(active_dep):
                item = exposures[active_dep[advisory_id]]
                advisory = advisories[item["advisory_id"]]
                dep = deployments[item["deployment_id"]]
                fix_by = item["opened_day"] + due_offset(advisory["severity"])
                accepted = self.is_accepted(item["deployment_id"], item["advisory_id"], cur_day)
                late = (cur_day > fix_by) and not accepted
                is_exploited = advisory["exploited_day"] is not None
                open_count += 1
                if late:
                    overdue += 1
                if is_exploited:
                    exploited += 1
                if not accepted:
                    risk += dep["criticality"] * advisory["severity"] * (10 if is_exploited else 1) * (5 if (cur_day > fix_by) else 1)
        return {"day": cur_day, "open_exposures": open_count,
                "overdue": overdue, "exploited_open": exploited, "risk": risk}

    def make_plan(self, day, slots):
        if slots == 0:
            return {"day": day, "slots": 0, "upgrades": []}
        store = self.store
        state = store.state
        exposures = state["exposures"]
        deployments = state["deployments"]
        advisories = state["advisories"]
        day_mod = day % 7
        closing_cache = {}
        candidates = []
        for exp_id in state["active"].values():
            item = exposures[exp_id]
            dep_id = item["deployment_id"]
            advisory_id = item["advisory_id"]
            if self.is_accepted(dep_id, advisory_id, day):
                continue
            dep = deployments[dep_id]
            if store.is_frozen(dep_id, day) or day_mod not in dep["windows"]:
                continue
            advisory = advisories[advisory_id]
            eco = item["ecosystem"] if "ecosystem" in item else advisory["ecosystem"]
            key = pkg_key(eco, item["package"])
            current_tuple = store.dep_pkg_tuples[dep_id].get(key)
            if current_tuple is None:
                continue
            cache_key = (advisory_id, key, current_tuple)
            versions = closing_cache.get(cache_key)
            if versions is None:
                versions = []
                adv_ranges = store.advisory_ranges[advisory_id]
                yanked = store.yanked_orders.get(key, ())
                releases = store.sorted_releases.get(key, [])
                idx = bisect.bisect_right(releases, current_tuple, key=lambda entry: entry[0])
                for vt, vs, rday in releases[idx:]:
                    if vt in yanked or rday > day:
                        continue
                    if not in_ranges_tuples(vt, adv_ranges):
                        versions.append((vt, vs))
                closing_cache[cache_key] = versions
            if not versions:
                continue
            late = day > item["fix_by"]
            exploited = advisory["exploited_day"] is not None and advisory["exploited_day"] <= day
            weight = dep["criticality"] * advisory["severity"] * (10 if exploited else 1) * (5 if late else 1)
            candidates.append({"weight": weight, "dep_id": dep_id, "advisory_id": advisory_id,
                               "key": key, "eco": eco, "pkg": item["package"], "versions": versions})
        candidates.sort(key=lambda c: (-c["weight"], c["dep_id"], c["advisory_id"]))

        upgrades = []
        dep_upgrades = {}  # dep_id -> {key:(vt,vs)}
        upgraded = set()   # (dep_id,key)
        groups = set()
        plain_slots = 0

        def slot_cost(eco, pkg, vt):
            if eco == "plain":
                return 1
            return 0 if (eco, pkg, vt) in groups else 1

        def can_afford(extra_cost):
            return plain_slots + len(groups) + extra_cost <= slots

        def add_upgrade(dep_id, key, eco, pkg, vt, vs):
            nonlocal plain_slots
            upgrades.append({"deployment_id": dep_id, "ecosystem": eco,
                             "package": pkg, "version": vs})
            upgraded.add((dep_id, key))
            dep_upgrades.setdefault(dep_id, {})[key] = (vt, vs)
            if eco == "plain":
                plain_slots += 1
            else:
                groups.add((eco, pkg, vt))

        possible_cache = {}

        def possible_upgrades(dep_id, key):
            # all released newer-than-current, not yanked, rday<=day
            ck = (dep_id, key)
            cached = possible_cache.get(ck)
            if cached is not None:
                return cached
            dep = deployments[dep_id]
            current_tuple = store.dep_pkg_tuples[dep_id].get(key)
            if current_tuple is None:
                possible_cache[ck] = []
                return []
            yanked = store.yanked_orders.get(key, ())
            releases = store.sorted_releases.get(key, [])
            idx = bisect.bisect_right(releases, current_tuple, key=lambda entry: entry[0])
            res = []
            for vt, vs, rday in releases[idx:]:
                if vt in yanked or rday > day:
                    continue
                res.append((vt, vs))
            possible_cache[ck] = res
            return res

        def set_cost(dep_id, new_upgrades):
            # incremental slot cost of adding new_upgrades dict {key:(vt,vs)} for dep_id
            # (only keys not already in upgraded)
            cost = 0
            seen_groups = set()
            for key, (vt, vs) in new_upgrades.items():
                if (dep_id, key) in upgraded:
                    continue
                eco = pkg_eco(key)
                pkg = pkg_name(key)
                if eco == "plain":
                    cost += 1
                else:
                    g = (eco, pkg, vt)
                    if g not in groups and g not in seen_groups:
                        cost += 1
                        seen_groups.add(g)
            return cost

        def try_add_single():
            for cand in candidates:
                dep_id = cand["dep_id"]; key = cand["key"]
                if (dep_id, key) in upgraded:
                    continue
                eco = cand["eco"]; pkg = cand["pkg"]
                for vt, vs in cand["versions"]:
                    cost = slot_cost(eco, pkg, vt)
                    if not can_afford(cost):
                        continue
                    new_dep_upg = dict(dep_upgrades.get(dep_id, {}))
                    new_dep_upg[key] = (vt, vs)
                    if not self.rule3_ok(dep_id, new_dep_upg):
                        continue
                    add_upgrade(dep_id, key, eco, pkg, vt, vs)
                    return True
            return False

        def find_closing_set(cand):
            dep_id = cand["dep_id"]
            target_key = cand["key"]
            if (dep_id, target_key) in upgraded:
                return None
            dep = deployments[dep_id]
            pkg_keys = list(dep["packages"].keys())
            options = {}
            for key in pkg_keys:
                if (dep_id, key) in upgraded:
                    continue
                if key == target_key:
                    options[key] = list(cand["versions"])
                else:
                    opts = possible_upgrades(dep_id, key)
                    options[key] = opts
            base_upg = dict(dep_upgrades.get(dep_id, {}))
            other_keys = [k for k in pkg_keys if k != target_key and (dep_id, k) not in upgraded]
            budget = slots - (plain_slots + len(groups))

            def search(t_vt, t_vs, extra_limit):
                partial = {target_key: (t_vt, t_vs)}
                if set_cost(dep_id, partial) > budget:
                    return None
                return dfs_limited(dep_id, base_upg, partial, other_keys, options, 0, extra_limit, budget)

            # fewest upgrades first (size = 1 + number of extra upgraded packages)
            for extra in range(0, len(other_keys) + 1):
                for t_vt, t_vs in options.get(target_key, []):
                    res = search(t_vt, t_vs, extra)
                    if res is not None:
                        return res
            return None

        def dfs_limited(dep_id, base_upg, partial, other_keys, options, idx, extra_left, budget):
            cost = set_cost(dep_id, partial)
            if cost > budget:
                return None
            merged = dict(base_upg)
            merged.update(partial)
            if self.rule3_ok(dep_id, merged):
                return dict(partial)
            if idx >= len(other_keys):
                return None
            key = other_keys[idx]
            # try keep
            res = dfs_limited(dep_id, base_upg, partial, other_keys, options, idx + 1, extra_left, budget)
            if res is not None:
                return res
            # try upgrade
            if extra_left <= 0:
                return None
            for vt, vs in options.get(key, []):
                partial2 = dict(partial)
                partial2[key] = (vt, vs)
                if set_cost(dep_id, partial2) > budget:
                    continue
                res = dfs_limited(dep_id, base_upg, partial2, other_keys, options, idx + 1, extra_left - 1, budget)
                if res is not None:
                    return res
            return None

        closing_cache_result = {}
        _MISSING = object()

        def try_add_set():
            for cand in candidates:
                dep_id = cand["dep_id"]; key = cand["key"]
                if (dep_id, key) in upgraded:
                    continue
                # only consider if this exposure could be closed at all (has versions)
                if not cand["versions"]:
                    continue
                base_snapshot = tuple(sorted((k2, v2[0]) for k2, v2 in dep_upgrades.get(dep_id, {}).items()))
                cache_key = (dep_id, key, base_snapshot)
                cached = closing_cache_result.get(cache_key, _MISSING)
                if cached is not _MISSING:
                    # revalidate affordability (budget may have shrunk)
                    if set_cost(dep_id, cached) > slots - (plain_slots + len(groups)):
                        cached = _MISSING
                    else:
                        # still rule3-ok because base for this dep unchanged
                        result = cached
                        for k in sorted(result.keys()):
                            if (dep_id, k) in upgraded:
                                continue
                            vt, vs = result[k]
                            eco = pkg_eco(k)
                            pkg = pkg_name(k)
                            add_upgrade(dep_id, k, eco, pkg, vt, vs)
                        return True
                result = find_closing_set(cand)
                if result is not None:
                    closing_cache_result[cache_key] = result
                if result is None:
                    continue
                # add in deterministic order: by package name? or by key
                # The spec doesn't specify order within the set; upgrades list just needs them.
                # Add target and others. We'll add in sorted key order for determinism.
                for k in sorted(result.keys()):
                    if (dep_id, k) in upgraded:
                        continue
                    vt, vs = result[k]
                    eco = pkg_eco(k)
                    pkg = pkg_name(k)
                    add_upgrade(dep_id, k, eco, pkg, vt, vs)
                return True
            return False

        while True:
            if try_add_single():
                continue
            if try_add_set():
                continue
            break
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
            if data.startswith(b"<!DOCTYPE html>"):
                self.send_header("Content-Type", "text/html; charset=utf-8")
            else:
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
