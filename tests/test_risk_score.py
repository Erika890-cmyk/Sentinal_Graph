"""
Tests for backend/risk_score.py (combined risk score)

Run from the project folder:
    python -m pytest tests -v
"""
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))
import risk_score as rs  # noqa: E402


def alert(entity, rule, score, start, end=None, etype="user", mitre="T1"):
    return {"entity": entity, "rule": rule, "score": score, "start": start, "end": end or start + 60,
            "entity_type": etype, "mitre": mitre, "reason": f"{rule} on {entity}"}


def test_levels():
    assert rs.level(20) == "Low" and rs.level(24) == "Low"
    assert rs.level(25) == "Medium" and rs.level(44) == "Medium"
    assert rs.level(45) == "High" and rs.level(100) == "High"


def test_single_alert_is_one_incident():
    inc = rs.combine([alert("U1", "off_hours", 20, 100)])
    assert len(inc) == 1 and inc[0]["score"] == 20 and inc[0]["level"] == "Low"


def test_two_rules_close_in_time_are_added():
    inc = rs.combine([alert("U1", "lateral_movement", 30, 1000), alert("U1", "off_hours", 20, 1500)])
    assert len(inc) == 1
    assert inc[0]["score"] == 50 and inc[0]["level"] == "High"
    assert inc[0]["rules"] == ["lateral_movement", "off_hours"]


def test_same_rule_twice_counts_once():
    inc = rs.combine([alert("U1", "off_hours", 20, 100), alert("U1", "off_hours", 20, 400)])
    assert len(inc) == 1 and inc[0]["score"] == 20


def test_far_apart_alerts_are_separate_incidents():
    inc = rs.combine([alert("U1", "off_hours", 20, 0), alert("U1", "lateral_movement", 30, rs.GAP_S + 1000)])
    assert len(inc) == 2


def test_different_entities_are_separate():
    inc = rs.combine([alert("U1", "off_hours", 20, 0), alert("U2", "off_hours", 20, 0)])
    assert len(inc) == 2


def test_user_and_computer_with_same_name_are_separate():
    inc = rs.combine([alert("X", "off_hours", 20, 0), alert("X", "shared_device", 25, 0, etype="computer")])
    assert len(inc) == 2


def test_score_is_capped_at_100():
    rules = [alert("U1", f"r{i}", 40, i) for i in range(4)]
    assert rs.combine(rules)[0]["score"] == 100


def test_sorted_highest_first_and_mitre_collected():
    inc = rs.combine([alert("U1", "a", 20, 0, mitre="T1078"), alert("U2", "b", 35, 0, mitre="T1110"),
                      alert("U2", "c", 30, 10, mitre="T1021")])
    assert [i["entity"] for i in inc] == ["U2", "U1"]
    assert inc[0]["mitre"] == ["T1021", "T1110"]


def test_empty():
    assert rs.combine([]) == []


def test_run_all_rules_on_empty_events():
    ev = pd.DataFrame(columns=["time", "src_user", "src_pc", "dst_pc", "result"])
    assert rs.run_all_rules(ev) == []
