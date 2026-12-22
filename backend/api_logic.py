"""
SentinelGraph API: the logic behind the endpoints (no web framework needed, so it is easy to test).

  load_incidents(path)           read outputs/incidents.json (made by explain.py) and give each incident an id
  filter_incidents(...)          level / min score / entity / rule / MITRE filters + limit
  stats(incidents)               counts for the dashboard cards and charts
  build_graph(events, ...)       nodes and edges in Cytoscape.js format for one user or computer
  overview(events, incidents)    numbers, trend lines and the rule table for the dashboard front page
  incident_events(events, inc)   the raw login rows behind one incident, each with a plain-English signal
"""
import json
from pathlib import Path

import numpy as np
import pandas as pd

import rule_common as common
import rule_failed_login as r1
import rule_lateral_movement as r3
import rule_off_hours as r4
import rule_shared_device as r2


def incident_id(inc: dict) -> str:
    return f"{inc['entity']}__{inc['start_s']}"


def load_incidents(path: Path) -> list:
    items = json.loads(Path(path).read_text(encoding="utf-8"))
    for it in items:
        it["id"] = incident_id(it)
    return items


def summary(inc: dict) -> dict:
    """The short form used in lists."""
    return {k: inc[k] for k in ("id", "entity", "entity_type", "score", "level", "when", "headline")} | {
        "rules": [b["rule"] for b in inc["score_breakdown"]], "mitre": [m["id"] for m in inc["mitre"]]}


def filter_incidents(items: list, level=None, min_score=0, entity=None, rule=None, mitre=None, limit=100) -> list:
    out = []
    for it in items:
        if level and it["level"].lower() != level.lower():
            continue
        if it["score"] < min_score:
            continue
        if entity and entity.lower() not in it["entity"].lower():
            continue
        if rule and rule not in [b["rule"] for b in it["score_breakdown"]]:
            continue
        if mitre and mitre.upper() not in [m["id"] for m in it["mitre"]]:
            continue
        out.append(it)
    return out[:max(limit, 0)]


def stats(items: list) -> dict:
    by_level = {"High": 0, "Medium": 0, "Low": 0}
    by_rule, by_mitre = {}, {}
    for it in items:
        by_level[it["level"]] = by_level.get(it["level"], 0) + 1
        for b in it["score_breakdown"]:
            by_rule[b["rule"]] = by_rule.get(b["rule"], 0) + 1
        for m in it["mitre"]:
            key = f"{m['id']} {m['name']}"
            by_mitre[key] = by_mitre.get(key, 0) + 1
    return {"incidents": len(items), "by_level": by_level, "by_rule": by_rule, "by_mitre": by_mitre,
            "top_score": max((i["score"] for i in items), default=0)}


def build_graph(events: pd.DataFrame, entity: str, entity_type="user", start=None, end=None, max_nodes=60) -> dict:
    """
    Cytoscape.js elements around one entity. events needs columns time, src_user, dst_pc, result.
    user      -> the computers this user logged in to (edge = how many logins, how many failed)
    computer  -> the users who logged in to it
    Optional start/end (seconds) restrict it to an incident window.
    """
    ev = events
    if start is not None:
        ev = ev[ev["time"].astype("int64") >= int(start)]
    if end is not None:
        ev = ev[ev["time"].astype("int64") <= int(end)]
    if entity_type == "user":
        ev = ev[ev["src_user"] == entity]
        key, centre_type, other_type = "dst_pc", "user", "computer"
    else:
        ev = ev[ev["dst_pc"] == entity]
        key, centre_type, other_type = "src_user", "computer", "user"
    col = "dst_pc" if entity_type == "user" else "src_user"
    ev = ev.assign(failed=(ev["result"] != "Success").astype(int))
    agg = (ev.groupby(col).agg(count=("time", "size"), failures=("failed", "sum"),
                               first=("time", "min"), last=("time", "max"))
           .sort_values("count", ascending=False).head(max_nodes))
    nodes = [{"data": {"id": entity, "label": entity, "type": centre_type, "centre": True}}]
    edges = []
    for other, r in agg.iterrows():
        nodes.append({"data": {"id": other, "label": other, "type": other_type, "centre": False}})
        src, dst = (entity, other) if entity_type == "user" else (other, entity)
        edges.append({"data": {"id": f"{src}->{dst}", "source": src, "target": dst, "count": int(r["count"]),
                               "failures": int(r["failures"]), "first": int(r["first"]), "last": int(r["last"])}})
    return {"entity": entity, "entity_type": entity_type, "nodes": nodes, "edges": edges,
            "truncated": len(ev[col].unique()) > max_nodes}


def clock(seconds: int) -> str:
    return f"day {seconds // 86400 + 1}, {seconds % 86400 // 3600:02d}:{seconds % 3600 // 60:02d}:{seconds % 60:02d}"


def rules_info() -> list:
    """The four rules with their settings, read from the rule files so this table can never drift."""
    return [
        {"rule": "failed_login_burst", "title": "Failed-login burst",
         "threshold": f"{r1.THRESHOLD}+ failures in {r1.WINDOW_S // 60} min"},
        {"rule": "lateral_movement", "title": "Lateral movement",
         "threshold": f"{r3.THRESHOLD}+ computers in {r3.WINDOW_S // 60} min, {r3.RATIO:g}x usual"},
        {"rule": "off_hours", "title": "Off-hours activity",
         "threshold": f"{r4.MIN_EVENTS}+ night logins in {r4.WINDOW_S // 60} min, {r4.RATIO:g}x usual"},
        {"rule": "shared_device", "title": "Shared device",
         "threshold": f"{r2.THRESHOLD}+ users in {r2.WINDOW_S // 60} min, {r2.RATIO:g}x usual"},
    ]


def overview(events: pd.DataFrame, items: list, report: dict = None, bin_s: int = 3600) -> dict:
    """Everything the front page needs in one call."""
    st = stats(items)
    users_ev = common.drop_machines(events)
    t = events["time"].astype("int64").to_numpy() if len(events) else np.array([0])
    first = int(t.min() // bin_s)
    n_bins = int(t.max() // bin_s) - first + 1
    idx = (t // bin_s) - first
    per_bin = np.bincount(idx, minlength=n_bins).tolist() if len(events) else [0]
    ub = (users_ev["time"].astype("int64") // bin_s - first) if len(users_ev) else pd.Series(dtype="int64")
    users_per_bin = (users_ev.assign(b=ub).groupby("b")["src_user"].nunique().reindex(range(n_bins), fill_value=0).tolist()
                     if len(users_ev) else [0] * n_bins)
    pcs_per_bin = (events.assign(b=idx).groupby("b")["dst_pc"].nunique().reindex(range(n_bins), fill_value=0).to_numpy()
                   if len(events) else np.zeros(n_bins, dtype=int))
    entities_per_bin = (np.array(users_per_bin) + pcs_per_bin).tolist()
    inc_bins, high_bins = [0] * n_bins, [0] * n_bins
    for it in items:
        b = min(max(it["start_s"] // bin_s - first, 0), n_bins - 1)
        inc_bins[b] += 1
        high_bins[b] += it["level"] == "High"
    n_users = int(users_ev["src_user"].nunique()) if len(users_ev) else 0
    n_pcs = int(pd.concat([events["src_pc"], events["dst_pc"]]).nunique()) if len(events) else 0
    high_entities = len({i["entity"] for i in items if i["level"] == "High"})
    by_rule = st["by_rule"]
    return {
        "pipeline": {"rows_read": (report or {}).get("rows_read"), "rows_kept": (report or {}).get("rows_kept"),
                     "entities": n_users + n_pcs, "login_events": int(len(events)), "incidents": st["incidents"]},
        "kpis": [
            {"key": "entities", "label": "Total entities", "value": n_users + n_pcs, "note": f"{n_users} users, {n_pcs} computers",
             "spark": entities_per_bin},
            {"key": "users", "label": "Active users", "value": n_users, "note": "unique users, computer accounts excluded",
             "spark": users_per_bin},
            {"key": "high", "label": "High-risk entities", "value": high_entities, "note": f"{st['by_level']['High']} high incidents",
             "spark": high_bins},
            {"key": "events", "label": "Login events", "value": int(len(events)), "note": "LogOn rows after cleaning",
             "spark": per_bin},
        ],
        "trend": {"bin_s": bin_s, "first_bin": first, "events": per_bin, "incidents": inc_bins},
        "severity": st["by_level"],
        "rules": [{**r, "alerts": by_rule.get(r["rule"], 0)} for r in rules_info()],
        "mitre": st["by_mitre"],
    }


def incident_events(events: pd.DataFrame, inc: dict, pad_s: int = 600, limit: int = 60) -> dict:
    """Raw login rows for an incident's entity and time window (plus pad_s either side)."""
    t = events["time"].astype("int64")
    col = "src_user" if inc["entity_type"] == "user" else "dst_pc"
    ev = events[(events[col] == inc["entity"]) & (t >= inc["start_s"] - pad_s) & (t <= inc["end_s"] + pad_s)]
    ev = ev.assign(ts=ev["time"].astype("int64")).sort_values("ts", kind="stable")
    rows = []
    for r in ev.head(limit).itertuples(index=False):
        tags = []
        if r.result != "Success":
            tags.append("Failed login")
        if (r.ts % 86400) // 3600 < 5:
            tags.append("Night-time")
        if r.src_pc != r.dst_pc:
            tags.append("Remote")
        rows.append({"time": int(r.ts), "clock": clock(int(r.ts)), "user": r.src_user, "device": r.src_pc,
                     "resource": r.dst_pc, "result": r.result, "signal": ", ".join(tags) if tags else "Normal"})
    return {"total": int(len(ev)), "shown": len(rows), "rows": rows}


def read_history(path: Path) -> list:
    """Past uploads, newest first (empty list when there are none or the file is damaged)."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (OSError, ValueError):
        return []


def add_history(path: Path, entry: dict, keep: int = 10) -> list:
    """Put one upload at the top of the history file and keep only the newest few."""
    items = ([entry] + read_history(path))[:keep]
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(items, indent=2), encoding="utf-8")
    return items


GRAPH_PRESETS = {
    "high_risk": {"label": "High-risk entities and their computers", "level": "High", "rule": None,
                  "cypher": "MATCH (u:User)-[e:LOGGED_IN]->(c:Computer)\nWHERE u.risk >= 45\nRETURN u, e, c"},
    "failed_logins": {"label": "Failed-login bursts", "level": None, "rule": "failed_login_burst",
                      "cypher": "MATCH (u:User)-[e:LOGGED_IN]->(c:Computer)\nWHERE e.failures >= 20\nRETURN u, e, c"},
    "many_computers": {"label": "Users on many computers", "level": None, "rule": "lateral_movement",
                       "cypher": "MATCH (u:User)-[:LOGGED_IN]->(c:Computer)\nWITH u, count(DISTINCT c) AS n WHERE n >= 8\nMATCH (u)-[e:LOGGED_IN]->(c2:Computer)\nRETURN u, e, c2"},
    "off_hours": {"label": "Off-hours logins", "level": None, "rule": "off_hours",
                  "cypher": "MATCH (u:User)-[e:LOGGED_IN]->(c:Computer)\nWHERE e.last_time % 86400 < 18000\nRETURN u, e, c"},
    "shared_devices": {"label": "Shared devices", "level": None, "rule": "shared_device",
                       "cypher": "MATCH (u:User)-[:LOGGED_IN]->(c:Computer)\nWITH c, count(DISTINCT u) AS n WHERE n >= 20\nMATCH (u2:User)-[e:LOGGED_IN]->(c)\nRETURN u2, e, c"},
    "all": {"label": "Top incidents", "level": None, "rule": None,
            "cypher": "MATCH (u:User)-[e:LOGGED_IN]->(c:Computer)\nWHERE u.risk > 0\nRETURN u, e, c"},
}


def graph_overview(events: pd.DataFrame, items: list, preset: str = "high_risk", max_incidents: int = 8,
                   per_entity: int = 10, pad_s: int = 900) -> dict:
    """
    One graph for several incidents at once (the Graph investigation page).
    The incidents are chosen by the preset (a risk level or a rule); each contributes its entity and the
    entities it connected to inside its time window. Nodes carry the risk of the incident they belong to.
    """
    if preset not in GRAPH_PRESETS:
        raise ValueError(f"unknown preset {preset}")
    cfg = GRAPH_PRESETS[preset]
    chosen = [i for i in items if (not cfg["level"] or i["level"] == cfg["level"])
              and (not cfg["rule"] or cfg["rule"] in [b["rule"] for b in i["score_breakdown"]])]
    chosen = sorted(chosen, key=lambda i: (-i["score"], i["start_s"]))[:max(max_incidents, 0)]
    t = events["time"].astype("int64")
    nodes, edges, rows = {}, {}, []
    for inc in chosen:
        ent, is_user = inc["entity"], inc["entity_type"] == "user"
        col, other_col = ("src_user", "dst_pc") if is_user else ("dst_pc", "src_user")
        ev = events[(events[col] == ent) & (t >= inc["start_s"] - pad_s) & (t <= inc["end_s"] + pad_s)]
        ev = ev.assign(failed=(ev["result"] != "Success").astype(int))
        agg = (ev.groupby(other_col).agg(count=("time", "size"), failures=("failed", "sum"))
               .sort_values("count", ascending=False).head(per_entity))
        n = nodes.setdefault(ent, {"id": ent, "label": ent, "type": "user" if is_user else "computer", "risk": 0, "level": None,
                                   "incident": None})
        if inc["score"] > n["risk"]:
            n.update(risk=inc["score"], level=inc["level"], incident=inc["id"])
        for other, r in agg.iterrows():
            nodes.setdefault(other, {"id": other, "label": other, "type": "computer" if is_user else "user", "risk": 0,
                                     "level": None, "incident": None})
            src, dst = (ent, other) if is_user else (other, ent)
            e = edges.setdefault((src, dst), {"id": f"{src}->{dst}", "source": src, "target": dst, "count": 0, "failures": 0})
            e["count"] += int(r["count"]); e["failures"] += int(r["failures"])
        top = max(inc["score_breakdown"], key=lambda b: b["points"])
        rows.append({"id": inc["id"], "entity": ent, "type": "User" if is_user else "Computer", "score": inc["score"],
                     "level": inc["level"], "connections": int(len(agg)), "main_rule": top["title"], "when": inc["when"]})
    return {"preset": preset, "label": cfg["label"], "cypher": cfg["cypher"], "incidents": len(chosen),
            "nodes": [{"data": v} for v in nodes.values()], "edges": [{"data": v} for v in edges.values()], "rows": rows}


def hourly_failed(events: pd.DataFrame) -> list:
    """Logins by hour of day (all days together): failed and successful."""
    h = ((events["time"].astype("int64") % 86400) // 3600).astype(int)
    failed = (events["result"] != "Success")
    out = []
    for hour in range(24):
        m = h == hour
        out.append({"hour": hour, "failed": int((m & failed).sum()), "success": int((m & ~failed).sum())})
    return out


def spikes(events: pd.DataFrame, z: float = 3.0, min_failed: int = 10) -> dict:
    """Z-score spike check on failed logins per hour.

    Every hour of the data (empty hours count as 0) gets z = (count - mean) / standard deviation.
    An hour is a spike when z >= `z` and it has at least `min_failed` failures, so a quiet system
    does not flag two failures as a spike."""
    failed = events.loc[events["result"] != "Success", "time"].astype("int64") // 3600
    if events.empty:
        return {"z": z, "min_failed": min_failed, "mean": 0.0, "std": 0.0, "series": [], "spikes": []}
    first, last = int(events["time"].astype("int64").min() // 3600), int(events["time"].astype("int64").max() // 3600)
    counts = failed.value_counts()
    series = [int(counts.get(h, 0)) for h in range(first, last + 1)]
    n = len(series)
    s_ = pd.Series(series, dtype=float)
    mean, std = float(s_.mean()), float(s_.std(ddof=0))
    # Logins follow the clock (busy by day, quiet at night), so an hour is compared with the same hour of
    # the OTHER days when there are at least 4 days of data. Otherwise it is compared with all hours.
    by_clock = n >= 4 * 24
    out = []
    for i, c in enumerate(series):
        if by_clock:
            peers = pd.Series([series[j] for j in range(i % 24, n, 24) if j != i], dtype=float)
            m_, sd_ = float(peers.mean()), float(peers.std(ddof=0))
        else:
            m_, sd_ = mean, std
        zs = (c - m_) / sd_ if sd_ > 0 else (float("inf") if c > m_ else 0.0)
        if zs >= z and c >= min_failed:
            h = first + i
            out.append({"hour": h, "when": f"day {h // 24 + 1}, {h % 24:02d}:00", "failed": c, "z": round(min(zs, 99.0), 1), "usual": round(m_, 1)})
    out.sort(key=lambda r: -r["z"])
    return {"z": z, "min_failed": min_failed, "mean": round(mean, 1), "std": round(std, 1), "compared_by": "same hour of other days" if by_clock else "all hours",
            "first_hour": first, "series": series, "spikes": out}


def alerts_by_day(items: list) -> list:
    """Incidents per day, split by level."""
    days = {}
    for i in items:
        d = days.setdefault(int(i["start_s"] // 86400) + 1, {"High": 0, "Medium": 0, "Low": 0})
        d[i["level"]] = d.get(i["level"], 0) + 1
    return [{"day": k, **v} for k, v in sorted(days.items())]


def user_table(events: pd.DataFrame, items: list, query: str = "", limit: int = 100) -> dict:
    """One row per user: logins, failures, computers reached, night logins and the highest incident score."""
    ev = events.assign(failed=(events["result"] != "Success").astype(int),
                       night=(((events["time"].astype("int64") % 86400) // 3600) < 5).astype(int))
    g = ev.groupby("src_user").agg(logins=("time", "size"), failures=("failed", "sum"), computers=("dst_pc", "nunique"),
                                   night=("night", "sum"))
    risk = {}
    for i in items:
        if i["entity_type"] == "user":
            risk[i["entity"]] = max(risk.get(i["entity"], 0), i["score"])
    g["risk"] = [risk.get(u, 0) for u in g.index]
    if query:
        g = g[g.index.str.contains(query, case=False, regex=False)]
    g = g.sort_values(["risk", "failures", "logins"], ascending=False)
    rows = [{"user": u, "logins": int(r.logins), "failures": int(r.failures), "computers": int(r.computers),
             "night": int(r.night), "risk": int(r.risk)} for u, r in g.head(limit).iterrows()]
    return {"total": int(len(g)), "rows": rows}


HUNTS = {
    "failed": {"title": "Users with many failed logins", "unit": "failed logins", "default": 20,
               "text": "Counts every failed login per user across the whole data set."},
    "computers": {"title": "Users reaching many computers in one day", "unit": "different computers", "default": 8,
                  "text": "For each user and day, how many different computers they logged in to."},
    "night": {"title": "Users with night-time logins", "unit": "night logins", "default": 5,
              "text": "Logins between 00:00 and 05:00, counted per user."},
    "shared": {"title": "Computers used by many different users", "unit": "different users", "default": 20,
               "text": "For each computer and day, how many different users logged in to it."},
}


def hunt(events: pd.DataFrame, kind: str, threshold: int = None, limit: int = 50) -> dict:
    """Ad-hoc hunting queries with an adjustable threshold. Returns a small table."""
    if kind not in HUNTS:
        raise ValueError(f"unknown hunt {kind}")
    cfg = HUNTS[kind]
    t = int(threshold if threshold is not None else cfg["default"])
    ts = events["time"].astype("int64")
    day = ts // 86400
    if kind == "failed":
        ev = events[events["result"] != "Success"]
        g = ev.groupby("src_user").agg(count=("time", "size"), computers=("dst_pc", "nunique"), first=("time", "min"), last=("time", "max"))
        ent = "User"
    elif kind == "computers":
        g = (events.assign(day=day).groupby(["src_user", "day"]).agg(count=("dst_pc", "nunique"), first=("time", "min"), last=("time", "max"))
             .reset_index().sort_values("count", ascending=False).drop_duplicates("src_user").set_index("src_user"))
        g["computers"] = g["count"]
        ent = "User"
    elif kind == "night":
        ev = events[((ts % 86400) // 3600) < 5]
        g = ev.groupby("src_user").agg(count=("time", "size"), computers=("dst_pc", "nunique"), first=("time", "min"), last=("time", "max"))
        ent = "User"
    else:
        g = (events.assign(day=day).groupby(["dst_pc", "day"]).agg(count=("src_user", "nunique"), first=("time", "min"), last=("time", "max"))
             .reset_index().sort_values("count", ascending=False).drop_duplicates("dst_pc").set_index("dst_pc"))
        g["computers"] = 1
        ent = "Computer"
    g = g[g["count"] >= t].sort_values("count", ascending=False)
    rows = [{"entity": e, "count": int(r["count"]), "first": clock(int(r["first"])), "last": clock(int(r["last"]))} for e, r in g.head(limit).iterrows()]
    return {"kind": kind, "title": cfg["title"], "text": cfg["text"], "unit": cfg["unit"], "threshold": t, "entity": ent,
            "total": int(len(g)), "rows": rows}


def search_events(events: pd.DataFrame, user: str = "", computer: str = "", result: str = "", limit: int = 100, offset: int = 0) -> dict:
    """Raw login rows filtered by user, computer (source or destination) and result."""
    ev = events
    if user:
        ev = ev[ev["src_user"].str.contains(user, case=False, regex=False)]
    if computer:
        ev = ev[(ev["src_pc"].str.contains(computer, case=False, regex=False)) | (ev["dst_pc"].str.contains(computer, case=False, regex=False))]
    if result in ("Success", "Fail"):
        ev = ev[ev["result"] == result]
    total = int(len(ev))
    ev = ev.sort_values("time", kind="stable").iloc[offset:offset + limit]
    rows = [{"clock": clock(int(r.time)), "user": r.src_user, "from": r.src_pc, "to": r.dst_pc,
             "result": r.result} for r in ev.itertuples(index=False)]
    return {"total": total, "shown": len(rows), "offset": offset, "rows": rows}


def playbooks() -> list:
    """Response playbooks: for every rule, what it means, how it maps to MITRE ATT&CK and what to do."""
    import explain
    mitre = {"failed_login_burst": "T1110", "lateral_movement": "T1021", "off_hours": "T1078", "shared_device": "T1078"}
    out = []
    for rule, action in explain.ACTIONS.items():
        m = explain.MITRE[mitre[rule]]
        out.append({"rule": rule, "title": explain.RULE_TITLES[rule], "mitre_id": mitre[rule], "mitre_name": m["name"],
                    "tactic": m["tactic"], "url": m["url"], "action": action})
    return out


BAND_RANGES = {0: "All data", 24: "Last 24 hours", 72: "Last 3 days"}


def band(events: pd.DataFrame, items: list, hours: int = 0) -> dict:
    """
    Headline numbers for a time range ending at the last login in the data, and the same numbers for the
    period just before it (so the page can show up and down arrows). hours=0 means all data, with no earlier period.
    """
    end = int(events["time"].max()) + 1 if len(events) else 0
    start = 0 if hours <= 0 else max(0, end - hours * 3600)
    span = end - start
    t = events["time"].astype("int64")

    def count(a, b):
        inc = [i for i in items if a <= i["start_s"] < b]
        return {"events": int(((t >= a) & (t < b)).sum()), "incidents": len(inc),
                "alerts": sum(len(i["score_breakdown"]) for i in inc), "ids": [i["id"] for i in inc]}

    now = count(start, end)
    prev = count(max(0, start - span), start) if hours > 0 and start > 0 else None
    return {"hours": hours, "label": BAND_RANGES.get(hours, f"Last {hours} hours"), "from": clock(start), "to": clock(end - 1),
            "now": now, "previous": ({k: v for k, v in prev.items() if k != "ids"} if prev else None)}


# ---------------------------------------------------------------- advanced hunting
GROUPS = {"user": "src_user", "source": "src_pc", "destination": "dst_pc", "result": "result", "hour": "hour", "day": "day"}


def aggregate(events: pd.DataFrame, user: str = "", computer: str = "", result: str = "", group_by: str = "user",
              min_count: int = 1, hour_from: int = 0, hour_to: int = 24, limit: int = 100) -> dict:
    """Query builder for advanced hunting: filter the login table, group it, count it."""
    if group_by not in GROUPS:
        raise ValueError(f"unknown group {group_by}")
    ev = events
    if user:
        ev = ev[ev["src_user"].str.contains(user, case=False, regex=False)]
    if computer:
        ev = ev[(ev["src_pc"].str.contains(computer, case=False, regex=False)) | (ev["dst_pc"].str.contains(computer, case=False, regex=False))]
    if result in ("Success", "Fail"):
        ev = ev[ev["result"] == result]
    ts = ev["time"].astype("int64")
    hr = (ts % 86400) // 3600
    if (hour_from, hour_to) != (0, 24):
        ev = ev[(hr >= hour_from) & (hr < hour_to)]
        ts = ev["time"].astype("int64")
    ev = ev.assign(hour=((ts % 86400) // 3600).astype(int), day=(ts // 86400).astype(int))
    col = GROUPS[group_by]
    g = ev.groupby(col).agg(events=("time", "size"), failed=("result", lambda r: int((r != "Success").sum())),
                            users=("src_user", "nunique"), computers=("dst_pc", "nunique"),
                            first=("time", "min"), last=("time", "max"))
    g = g[g["events"] >= min_count].sort_values("events", ascending=False)
    rows = [{"key": str(k), "events": int(r["events"]), "failed": int(r["failed"]), "users": int(r["users"]),
             "computers": int(r["computers"]), "first": clock(int(r["first"])), "last": clock(int(r["last"]))}
            for k, r in g.head(limit).iterrows()]
    return {"group_by": group_by, "matched": int(len(ev)), "total": int(len(g)), "rows": rows}


SCENARIOS = [
    {"id": "failed_paths", "title": "Users with many failed logins", "tactic": "Credential Access",
     "text": "Accounts with the most failed attempts and the computers they were aimed at.", "params": []},
    {"id": "wide_reach", "title": "Users reaching many computers", "tactic": "Lateral Movement",
     "text": "Accounts that logged in to the largest number of different computers. Possible lateral movement.", "params": []},
    {"id": "shared_pcs", "title": "Computers shared by many users", "tactic": "Lateral Movement",
     "text": "Computers that many different accounts log in to. Possible jump hosts or stolen credentials.", "params": []},
    {"id": "night_paths", "title": "Night-time access paths", "tactic": "Exploratory",
     "text": "Who logged in between midnight and 05:00 and where.", "params": []},
    {"id": "relationship_map", "title": "Entity relationship map", "tactic": "Exploratory",
     "text": "How the busiest users and computers connect.", "params": []},
    {"id": "user_neighbours", "title": "Paths from one user", "tactic": "Exploratory",
     "text": "The computers a user logged in to, and the other users on those computers.", "params": ["a"]},
    {"id": "between", "title": "Paths between two entities", "tactic": "Exploratory",
     "text": "Provide two users to see the computers that connect them.", "params": ["a", "b"]},
]


def _graph(edges: pd.DataFrame, users: set, extra_pcs=None, max_nodes: int = 60) -> dict:
    """edges: columns src_user, dst_pc, n, failed. Builds nodes/edges for the hunting graph."""
    nodes, links = {}, []
    for r in edges.itertuples(index=False):
        u, c = r.src_user, r.dst_pc
        nodes.setdefault("u:" + u, {"id": "u:" + u, "label": u, "type": "user", "events": 0, "failed": 0})
        nodes.setdefault("c:" + c, {"id": "c:" + c, "label": c, "type": "computer", "events": 0, "failed": 0})
        for k in ("u:" + u, "c:" + c):
            nodes[k]["events"] += int(r.n); nodes[k]["failed"] += int(r.failed)
        links.append({"source": "u:" + u, "target": "c:" + c, "n": int(r.n), "failed": int(r.failed)})
    if len(nodes) > max_nodes:
        keep = set(sorted(nodes, key=lambda k: -nodes[k]["events"])[:max_nodes])
        nodes = {k: v for k, v in nodes.items() if k in keep}
        links = [l for l in links if l["source"] in keep and l["target"] in keep]
    return {"nodes": list(nodes.values()), "edges": links}


def scenario(events: pd.DataFrame, sid: str, a: str = "", b: str = "", top: int = 8) -> dict:
    """Hunting graph: predefined scenarios that return a small graph plus a one-line finding."""
    ids = {s["id"]: s for s in SCENARIOS}
    if sid not in ids:
        raise ValueError(f"unknown scenario {sid}")
    ev = events
    ev = ev.assign(failed=(ev["result"] != "Success").astype(int))
    ts = ev["time"].astype("int64")

    def edges_of(sub):
        return sub.groupby(["src_user", "dst_pc"]).agg(n=("time", "size"), failed=("failed", "sum")).reset_index()

    if sid == "failed_paths":
        bad = ev[ev["failed"] == 1]
        users = bad.groupby("src_user").size().sort_values(ascending=False).head(top).index
        g = _graph(edges_of(bad[bad["src_user"].isin(users)]).sort_values("n", ascending=False).head(150), set(users))
        note = f"Top {len(users)} users by failed logins"
    elif sid == "wide_reach":
        reach = ev.groupby("src_user")["dst_pc"].nunique().sort_values(ascending=False).head(top)
        users = reach.index
        e = edges_of(ev[ev["src_user"].isin(users)]).sort_values("n", ascending=False).groupby("src_user").head(10)
        g = _graph(e, set(users))
        note = f"Top {len(users)} users reach up to {int(reach.iloc[0]) if len(reach) else 0} different computers"
    elif sid == "shared_pcs":
        pcs = ev.groupby("dst_pc")["src_user"].nunique().sort_values(ascending=False).head(top)
        e = edges_of(ev[ev["dst_pc"].isin(pcs.index)]).sort_values("n", ascending=False).head(150)
        g = _graph(e, set())
        note = f"Top {len(pcs)} computers are used by up to {int(pcs.iloc[0]) if len(pcs) else 0} different users"
    elif sid == "night_paths":
        n = ev[((ts % 86400) // 3600) < 5]
        users = n.groupby("src_user").size().sort_values(ascending=False).head(top).index
        g = _graph(edges_of(n[n["src_user"].isin(users)]).sort_values("n", ascending=False).head(150), set(users))
        note = f"Top {len(users)} users by night-time logins (00:00-05:00)"
    elif sid == "relationship_map":
        users = ev.groupby("src_user").size().sort_values(ascending=False).head(top).index
        e = edges_of(ev[ev["src_user"].isin(users)]).sort_values("n", ascending=False).groupby("src_user").head(6)
        g = _graph(e, set(users))
        note = f"The {len(users)} busiest users and their most used computers"
    elif sid == "user_neighbours":
        if not a:
            raise ValueError("enter a user")
        mine = ev[ev["src_user"] == a]
        if mine.empty:
            return {"id": sid, "title": ids[sid]["title"], "note": f"No events for user {a}", "nodes": [], "edges": []}
        pcs = mine.groupby("dst_pc").size().sort_values(ascending=False).head(12).index
        others = ev[ev["dst_pc"].isin(pcs) & (ev["src_user"] != a)]
        top_o = others.groupby("src_user").size().sort_values(ascending=False).head(10).index
        sub = pd.concat([mine[mine["dst_pc"].isin(pcs)], others[others["src_user"].isin(top_o)]])
        g = _graph(edges_of(sub), {a})
        note = f"{a} used {len(pcs)} computers shared with {len(top_o)} other users"
    else:
        if not a or not b:
            raise ValueError("enter two users")
        pa = set(ev[ev["src_user"] == a]["dst_pc"]); pb = set(ev[ev["src_user"] == b]["dst_pc"]); both = pa & pb
        sub = ev[ev["src_user"].isin([a, b]) & ev["dst_pc"].isin(both)]
        g = _graph(edges_of(sub), {a, b})
        note = (f"{a} and {b} both log in to {len(both)} computer(s)" if both else f"No computer is shared by {a} and {b}")
    for nd in g["nodes"]:
        nd["failed"] = int(nd["failed"])
    return {"id": sid, "title": ids[sid]["title"], "tactic": ids[sid]["tactic"], "note": note, **g}


# ---------------------------------------------------------------- schema-change check
def schema_check(report: dict, previous: dict = None) -> list:
    """Plain-language warnings about an upload: has the file's shape changed or is it unhealthy?
    report / previous are validation reports (as written by ingest). Returns [{"level": "warning"|"info", "text": str}]."""
    notes = []
    if not report:
        return notes
    read, bad = int(report.get("rows_read", 0)), int(report.get("bad_rows", 0))
    reasons = report.get("bad_rows_by_reason", {}) or {}
    if read and bad / read > 0.05:
        notes.append({"level": "warning", "text": f"{bad / read:.0%} of the rows were rejected ({bad:,} of {read:,}). Check the file before trusting the results."})
    wrong = int(reasons.get("wrong_field_count", 0))
    if bad and wrong / bad > 0.5:
        notes.append({"level": "warning", "text": "Most rejected rows have the wrong number of columns. The file format may have changed: Sentinel Graph expects 9 comma-separated columns with no header row."})
    elif bad and int(reasons.get("bad_result", 0)) / bad > 0.5:
        notes.append({"level": "warning", "text": "Most rejected rows have a result other than Success or Fail. The result column may have changed."})
    elif bad and int(reasons.get("bad_time", 0)) / bad > 0.5:
        notes.append({"level": "warning", "text": "Most rejected rows have a time that is not a number. The time column may be in a different format."})
    dups = int(report.get("duplicates_removed", 0))
    if read and dups / read > 0.10:
        notes.append({"level": "warning", "text": f"{dups / read:.0%} of the rows were duplicates. The file may contain repeated exports."})
    if previous:
        def ratio(key):
            a, b = float(report.get(key) or 0), float(previous.get(key) or 0)
            return (a / b) if a and b else None
        for key, label in (("distinct_source_users", "users"), ("distinct_computers", "computers")):
            r = ratio(key)
            if r and (r > 3 or r < 1 / 3):
                notes.append({"level": "info", "text": f"The number of {label} is {r:.1f}x the previous upload ({int(previous[key]):,} before, {int(report[key]):,} now). Thresholds tuned on the earlier data may need review."})
        r = ratio("rows_kept")
        if r and (r > 10 or r < 0.1):
            notes.append({"level": "info", "text": f"This file has {r:.1f}x the rows of the previous upload."})
        span = lambda x: max(0, float(x.get("time_last") or 0) - float(x.get("time_first") or 0))
        if span(report) and span(previous):
            r = span(report) / span(previous)
            if r > 3 or r < 1 / 3:
                notes.append({"level": "info", "text": f"The time span is {r:.1f}x the previous upload. Rules that compare a user with their own history behave differently on very short or very long data."})
    if not notes:
        notes.append({"level": "info", "text": "The file has the same shape as expected. No schema changes found."})
    return notes


# ---------------------------------------------------------------- forecast
def forecast(events: pd.DataFrame, horizon: int = 24, k: float = 2.0) -> dict:
    """Expected failed logins for the next `horizon` hours, using the same hour of earlier days.

    expected = mean of that clock hour over all days in the data, upper = expected + k standard deviations.
    A deliberately simple seasonal average: easy to explain, and it needs at least 3 full days to be useful."""
    if events.empty:
        return {"ok": False, "reason": "No events.", "hours": []}
    ts = events["time"].astype("int64")
    first, last = int(ts.min() // 3600), int(ts.max() // 3600)
    n = last - first + 1
    if n < 72:
        return {"ok": False, "reason": f"Needs at least 3 days of data to forecast; this file covers {n / 24:.1f} days.", "hours": []}
    counts = (events.loc[events["result"] != "Success", "time"].astype("int64") // 3600).value_counts()
    series = pd.Series([int(counts.get(h, 0)) for h in range(first, last + 1)], dtype=float)
    clock_hour = [(first + i) % 24 for i in range(n)]
    prof = pd.DataFrame({"h": clock_hour, "v": series.values}).groupby("h")["v"].agg(["mean", "std"]).fillna(0)
    out = []
    for step in range(1, horizon + 1):
        h = last + step
        m, sd = float(prof.loc[h % 24, "mean"]), float(prof.loc[h % 24, "std"])
        out.append({"hour": h, "when": f"day {h // 24 + 1}, {h % 24:02d}:00", "expected": round(m, 1), "upper": round(m + k * sd, 1)})
    recent = [int(v) for v in series.values[-24:]]
    return {"ok": True, "k": k, "days": round(n / 24, 1), "recent": recent, "hours": out,
            "total_expected": round(sum(r["expected"] for r in out), 1),
            "peak": max(out, key=lambda r: r["expected"])}
