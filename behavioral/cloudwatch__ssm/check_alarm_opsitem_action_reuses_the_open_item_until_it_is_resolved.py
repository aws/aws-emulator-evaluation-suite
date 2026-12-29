"""alarm-opsitem-action-reuses-the-open-item-until-it-is-resolved."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alarm-opsitem-action-reuses-the-open-item-until-it-is-resolved"
GROUP = "alarm-opsitem-action"
SERVICES = ["cloudwatch", "ssm"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, want_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(10.0, min(want_s, left - 90.0))


def _items(ssm, alarm: str) -> dict:
    """Status by OpsItemId of every OpsItem whose title names ``alarm``."""
    out: dict = {}
    # A Title filter value is 4 to 20 characters: narrow by the name's unique tail, then match.
    narrow = [{"Key": "Title", "Values": [alarm[-16:]], "Operator": "Contains"}]
    for page in ssm.get_paginator("describe_ops_items").paginate(OpsItemFilters=narrow):
        for item in page["OpsItemSummaries"]:
            if f"'{alarm}'" in item["Title"]:
                out[item["OpsItemId"]] = item["Status"]
    return out


def _delete_items(ssm, alarm: str, known: set) -> None:
    """Delete every OpsItem seen or listed for the alarm; the delete itself completes eventually."""
    for item_id in sorted(set(known) | set(_items(ssm, alarm))):
        _teardown(lambda i=item_id: ssm.delete_ops_item(OpsItemId=i),
                  "OpsItemNotFoundException")()


def _flip_to_alarm(cw, alarm: str) -> None:
    cw.set_alarm_state(AlarmName=alarm, StateValue="OK", StateReason="signal recovered")
    cw.set_alarm_state(AlarmName=alarm, StateValue="ALARM", StateReason="signal breached")


def _alarm_entries(ctx, cw, alarm: str, count: int, budget_s: float) -> int:
    """Number of the alarm's history updates into ALARM, once there are at least ``count``."""
    start = time.monotonic()
    while True:
        entered = 0
        for page in cw.get_paginator("describe_alarm_history").paginate(
                AlarmName=alarm, HistoryItemType="StateUpdate"):
            for item in page["AlarmHistoryItems"]:
                state = json.loads(item["HistoryData"])["newState"]["stateValue"]
                entered += state == "ALARM"
        if entered >= count:
            return entered
        if time.monotonic() - start > _cap(ctx, budget_s):
            raise AssertionError(f"alarm history shows {entered} update(s) into ALARM, not {count}")
        time.sleep(2)


def _wait_count(ctx, ssm, cw, alarm: str, count: int, budget_s: float, reflip_s=None):
    """``(seconds since the last flip, flips, items)`` once ``count`` OpsItems name the alarm.

    With ``reflip_s``, the alarm re-enters ALARM each time that long passes with no item yet.
    """
    start = flipped = time.monotonic()
    flips = 0
    while True:
        items = _items(ssm, alarm)
        if len(items) >= count:
            return time.monotonic() - flipped, flips, items
        if reflip_s is not None and time.monotonic() - flipped > reflip_s:
            _flip_to_alarm(cw, alarm)
            flipped = time.monotonic()
            flips += 1
        if time.monotonic() - start > _cap(ctx, budget_s):
            actions = [h["HistorySummary"] for h in cw.describe_alarm_history(
                AlarmName=alarm, HistoryItemType="Action")["AlarmHistoryItems"]]
            raise AssertionError(
                f"expected {count} OpsItem(s) for the alarm, found {items!r}; actions {actions!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c4", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """An alarm's opsitem action opens one OpsItem; re-entering ALARM while it is open adds none,
    and once that OpsItem is resolved the next ALARM opens a new one.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/OpsCenter-create-OpsItems-from-CloudWatch-Alarms.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/OpsCenter-configuring-an-existing-alarm-programmatically.html
    """
    ssm = ctx.client("ssm")
    cw = ctx.client("cloudwatch")
    alarm = ctx.unique_name("sim2real-xsvc-opsdedup-")

    known: set = set()
    # Registered first so it runs after the alarm is gone and can open no further OpsItem.
    ctx.on_cleanup(lambda: _delete_items(ssm, alarm, known))
    cw.put_metric_alarm(
        AlarmName=alarm, Namespace="Sim2Real/OpsDedup", MetricName="Signal",
        Statistic="Sum", Period=60, EvaluationPeriods=1, Threshold=1.0,
        ComparisonOperator="GreaterThanOrEqualToThreshold", ActionsEnabled=True,
        AlarmActions=[f"arn:aws:ssm:{ctx.region}:{ctx.account}:opsitem:4"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[alarm]), "ResourceNotFound"))

    _flip_to_alarm(cw, alarm)
    # An action that fires before the new alarm's opsitem action is usable opens nothing, so the
    # alarm re-enters ALARM until the first item appears; every flip is counted below.
    latency, reflips, first = _wait_count(ctx, ssm, cw, alarm, 1, 300.0, reflip_s=60.0)
    flips = 1 + reflips
    assert list(first.values()) == ["Open"], f"the first ALARM opened {first!r}"
    first_id = next(iter(first))
    assert re.fullmatch(r"oi-[0-9a-f]{12}", first_id), f"OpsItem id was {first_id!r}"
    known.update(first)
    detail = ssm.get_ops_item(OpsItemId=first_id)["OpsItem"]
    assert detail["Title"] == f"CloudWatch alarm - '{alarm}' is in ALARM state", (
        f"OpsItem title was {detail['Title']!r}")
    assert detail.get("Severity") == "4", f"OpsItem severity was {detail.get('Severity')!r}"

    _flip_to_alarm(cw, alarm)
    flips += 1
    # The open OpsItem absorbs the second ALARM: hold for three times the first item's latency.
    # This absence window is the check's own choice, not an AWS-defined period, so it is not
    # tagged timing:real-time; it scales with the latency measured for the first OpsItem.
    window = max(30.0, 3 * latency)
    deadline = time.monotonic() + window
    seen = set(first)
    while time.monotonic() < deadline:
        seen |= set(_items(ssm, alarm))
        known.update(seen)
        time.sleep(2)
    assert seen == {first_id}, (
        f"re-entering ALARM with the OpsItem open produced {sorted(seen)!r} over {window:.0f}s")
    entered = _alarm_entries(ctx, cw, alarm, flips, 60.0)
    assert entered == flips, f"alarm history shows {entered} updates into ALARM, not {flips}"
    held = ssm.get_ops_item(OpsItemId=first_id)["OpsItem"]["Status"]
    assert held == "Open", f"the first OpsItem read {held!r} after the second ALARM"

    ssm.update_ops_item(OpsItemId=first_id, Status="Resolved")
    # The update is read back before the next ALARM, so the action sees the item resolved.
    deadline = time.monotonic() + _cap(ctx, 60.0)
    while (resolved := ssm.get_ops_item(OpsItemId=first_id)["OpsItem"]["Status"]) != "Resolved":
        if time.monotonic() > deadline:
            raise AssertionError(f"the resolved OpsItem still reads {resolved!r}")
        time.sleep(2)
    _flip_to_alarm(cw, alarm)
    _, _, after = _wait_count(ctx, ssm, cw, alarm, 2, 300.0)
    known.update(after)
    assert len(after) == 2, f"after resolving, the alarm's OpsItems were {after!r}"
    fresh_ids = [i for i in after if i != first_id]
    assert len(fresh_ids) == 1 and re.fullmatch(r"oi-[0-9a-f]{12}", fresh_ids[0]), (
        f"the new OpsItem ids were {fresh_ids!r}")
    fresh = [ssm.get_ops_item(OpsItemId=i)["OpsItem"]["Status"] for i in fresh_ids]
    assert fresh == ["Open"], f"the OpsItem opened after resolution reads {fresh!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
