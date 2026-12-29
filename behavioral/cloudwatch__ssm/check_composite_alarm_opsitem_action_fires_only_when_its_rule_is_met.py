"""composite-alarm-opsitem-action-fires-only-when-its-rule-is-met."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "composite-alarm-opsitem-action-fires-only-when-its-rule-is-met"
GROUP = "composite-alarm-opsitems"
SERVICES = ["cloudwatch", "ssm"]

_WAIT_S = 240.0


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, budget_s: float, label: str):
    """Re-read until ``done`` holds; raise naming the last value once the budget is spent."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"gave up after {budget_s:.0f}s on {label}; last read {value!r}")
        time.sleep(2.0)


def _composite(cw, name: str) -> dict:
    got = cw.describe_alarms(AlarmNames=[name], AlarmTypes=["CompositeAlarm"])["CompositeAlarms"]
    assert len(got) == 1, f"describe_alarms found {len(got)} composite alarms named {name!r}"
    return got[0]


def _action_states(cw, name: str) -> list:
    """actionState of every Action history item the composite alarm recorded, newest first."""
    states = []
    pages = cw.get_paginator("describe_alarm_history").paginate(
        AlarmName=name, AlarmTypes=["CompositeAlarm"], HistoryItemType="Action")
    for page in pages:
        for item in page["AlarmHistoryItems"]:
            states.append(json.loads(item["HistoryData"]).get("actionState"))
    return states


def _linked_arns(summary: dict) -> list:
    """ARNs an OpsItem lists in its /aws/resources operational data."""
    raw = summary.get("OperationalData", {}).get("/aws/resources", {}).get("Value", "[]")
    return [r.get("arn") for r in json.loads(raw)]


def _items_for(ssm, linked, since: str) -> list:
    """OpsItem summaries created after ``since`` whose /aws/resources holds an ARN ``linked`` accepts."""
    hits, token = [], None
    flt = [{"Key": "CreatedTime", "Values": [since], "Operator": "GreaterThan"}]
    while True:
        kw = {"OpsItemFilters": flt, "MaxResults": 50}
        if token:
            kw["NextToken"] = token
        page = ssm.describe_ops_items(**kw)
        for summary in page.get("OpsItemSummaries", []):
            if any(linked(arn) for arn in _linked_arns(summary)):
                hits.append(summary)
        token = page.get("NextToken")
        if not token:
            return hits


def _purge_items(ssm, alarm_name: str, since: str) -> None:
    suffix = f":alarm:{alarm_name}"
    for summary in _items_for(ssm, lambda a: str(a).endswith(suffix), since):
        _teardown(lambda i=summary["OpsItemId"]: ssm.delete_ops_item(OpsItemId=i),
                  "OpsItemNotFoundException")()


def _first_alarm_trigger(cw, name: str) -> dict:
    """{child ARN: state} the composite's earliest StateUpdate into ALARM names as triggering."""
    into_alarm = []
    pages = cw.get_paginator("describe_alarm_history").paginate(
        AlarmName=name, AlarmTypes=["CompositeAlarm"], HistoryItemType="StateUpdate")
    for page in pages:
        for item in page["AlarmHistoryItems"]:
            new = json.loads(item["HistoryData"]).get("newState", {})
            if new.get("stateValue") == "ALARM":
                into_alarm.append((item["Timestamp"], new))
    assert into_alarm, f"{name} recorded no StateUpdate into ALARM"
    reason = min(into_alarm, key=lambda t: t[0])[1].get("stateReasonData")
    assert isinstance(reason, dict), f"newState.stateReasonData is {type(reason).__name__}, expected an object"
    return {t["arn"]: t["state"]["value"] for t in reason.get("triggeringAlarms", [])}


def _one_item(ssm, arn: str, since: str, label: str) -> dict:
    """Wait for the OpsItem linked to ``arn``, then require it to be the only one."""
    found = _wait_for(lambda: _items_for(ssm, lambda a: a == arn, since), lambda f: len(f) >= 1,
                      _WAIT_S, f"an OpsItem linked to the {label} composite")
    assert len(found) == 1, f"the {label} composite created {len(found)} OpsItems, expected 1"
    item = found[0]
    assert re.fullmatch(r"oi-[0-9a-f]{12}", item["OpsItemId"]), (
        f"OpsItemId has shape {len(item['OpsItemId'])} chars, expected oi- and 12 hex digits")
    return item


def _raise_child(cw, child: str, composite: str) -> None:
    """Drive ``child`` to ALARM until ``composite``'s OpsItem action reports Succeeded.

    A failed first action is re-driven with a fresh OK -> ALARM, up to three rounds."""
    for round_no in range(3):
        before = len(_action_states(cw, composite))
        if round_no:
            cw.set_alarm_state(AlarmName=child, StateValue="OK", StateReason="sim2real lowered")
            _wait_for(lambda: _composite(cw, composite)["StateValue"], lambda v: v == "OK",
                      90.0, f"{composite} to return to OK")
        cw.set_alarm_state(AlarmName=child, StateValue="ALARM", StateReason="sim2real raised")
        states = _wait_for(lambda: _action_states(cw, composite), lambda s: len(s) > before,
                           _WAIT_S, f"an Action history item on {composite}")
        if states[0] == "Succeeded":
            return
        time.sleep(2.0 * 2 ** round_no)
    newest = cw.describe_alarm_history(AlarmName=composite, AlarmTypes=["CompositeAlarm"],
                                       HistoryItemType="Action", MaxRecords=1)["AlarmHistoryItems"]
    detail = [(i["HistorySummary"], i["HistoryData"]) for i in newest]
    raise AssertionError(f"{composite}'s OpsItem action never succeeded; states {states!r}, newest {detail!r}")


@tags(
    "axis:negative-delivery",
    "cap:c4",
    "cap:c7",
    "concern:eventing",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A composite alarm with an OpsItem action creates one OpsItem linked to it once its rule is met;
    an AND composite with one child still unraised stays OK and creates none until that child alarms.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/alarm-combining.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/OpsCenter-create-OpsItems-from-CloudWatch-Alarms.html
    """
    cw = ctx.client("cloudwatch")
    ssm = ctx.client("ssm")
    since = (datetime.now(timezone.utc) - timedelta(minutes=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    metrics_ns = ctx.unique_name("sim2real/xsvc-composite-")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    children = {}
    for label in ("first", "second"):
        child = ctx.unique_name(f"sim2real-xsvc-cmp-{label}-")
        cw.put_metric_alarm(
            AlarmName=child, Namespace=metrics_ns, MetricName="Idle", Statistic="Sum",
            Period=60, EvaluationPeriods=1, Threshold=10.0,
            ComparisonOperator="GreaterThanOrEqualToThreshold", TreatMissingData="ignore",
            Tags=tag,
        )
        ctx.on_cleanup(_teardown(lambda n=child: cw.delete_alarms(AlarmNames=[n]),
                                 "ResourceNotFound"))
        children[label] = child

    action = f"arn:aws:ssm:{ctx.region}:{ctx.account}:opsitem:2#CATEGORY=Performance"
    rules = {
        "single": f'ALARM("{children["first"]}")',
        "both": f'ALARM("{children["first"]}") AND ALARM("{children["second"]}")',
    }
    composites = {}
    for label, rule in rules.items():
        name = ctx.unique_name(f"sim2real-xsvc-cmp-{label}-")
        # Before the alarm exists, so any OpsItem it creates is found by name and removed.
        ctx.on_cleanup(lambda n=name: _purge_items(ssm, n, since))
        cw.put_composite_alarm(AlarmName=name, AlarmRule=rule, AlarmActions=[action],
                               ActionsEnabled=True, Tags=tag)
        ctx.on_cleanup(_teardown(lambda n=name: cw.delete_alarms(AlarmNames=[n]),
                                 "ResourceNotFound"))
        composites[label] = name

    single = _composite(cw, composites["single"])
    assert single["AlarmActions"] == [action], f"AlarmActions read back as {single['AlarmActions']!r}"
    assert single["AlarmRule"] == rules["single"], f"AlarmRule read back as {single['AlarmRule']!r}"
    both = _wait_for(lambda: _composite(cw, composites["both"]), lambda c: c["StateValue"] == "OK",
                     90.0, "the AND composite's first evaluation to OK")
    assert both["AlarmRule"] == rules["both"], f"AlarmRule read back as {both['AlarmRule']!r}"
    child_arns = {}
    for label, child in children.items():
        got = cw.describe_alarms(AlarmNames=[child], AlarmTypes=["MetricAlarm"])["MetricAlarms"]
        assert len(got) == 1, f"describe_alarms found {len(got)} metric alarms named {child!r}"
        child_arns[label] = got[0]["AlarmArn"]

    _raise_child(cw, children["first"], composites["single"])
    item = _one_item(ssm, single["AlarmArn"], since, "single-child")
    assert item.get("Source") == "CloudWatch Alarm", f"OpsItem Source is {item.get('Source')!r}"
    assert item.get("Severity") == "2", f"OpsItem Severity is {item.get('Severity')!r}, action asked 2"
    assert item.get("Category") == "Performance", f"OpsItem Category is {item.get('Category')!r}"
    assert item.get("Status") == "Open", f"new OpsItem Status is {item.get('Status')!r}"
    assert _linked_arns(item) == [single["AlarmArn"]], (
        f"/aws/resources lists {len(_linked_arns(item))} ARNs; expected only the composite's own")

    both = _composite(cw, composites["both"])
    assert both["StateValue"] == "OK", f"AND composite with one child raised is {both['StateValue']!r}"
    stray = _items_for(ssm, lambda a: a == both["AlarmArn"], since)
    assert stray == [], f"the unmet AND composite created {len(stray)} OpsItem(s)"
    assert _action_states(cw, composites["both"]) == [], "the unmet AND composite recorded an action"

    # Meeting the rule releases it: the second child alarms and the AND composite acts once.
    _raise_child(cw, children["second"], composites["both"])
    later = _one_item(ssm, both["AlarmArn"], since, "AND")
    assert later.get("Source") == "CloudWatch Alarm", f"AND OpsItem Source is {later.get('Source')!r}"
    assert _composite(cw, composites["both"])["StateValue"] == "ALARM", "AND composite not in ALARM"
    # Barrier: its first ALARM transition already saw both children alarmed, so the first child
    # alone never moved it, and its single OpsItem came from the met rule.
    trigger = _first_alarm_trigger(cw, composites["both"])
    want = {child_arns["first"]: "ALARM", child_arns["second"]: "ALARM"}
    assert trigger == want, (
        f"the AND composite first alarmed on child states {sorted(trigger.values())!r}; "
        "expected both children in ALARM")
    again = _items_for(ssm, lambda a: a == single["AlarmArn"], since)
    assert len(again) == 1, f"the single-child composite now has {len(again)} OpsItems, expected 1"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
