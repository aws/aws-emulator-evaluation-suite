"""ssm-opsitem-action-severity-category-and-region-validated-before-delivery."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ssm-opsitem-action-severity-category-and-region-validated-before-delivery"
GROUP = "alerting"
SERVICES = ["cloudwatch", "ssm"]

_COMMON_ALARM_KWARGS: dict[str, Any] = dict(
    Namespace="AWS/EC2",
    MetricName="CPUUtilization",
    Statistic="Average",
    Period=60,
    EvaluationPeriods=1,
    Threshold=80.0,
    ComparisonOperator="GreaterThanThreshold",
)


def _reject(fn):
    """The (Code, Message) of the ClientError ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        error = exc.response.get("Error", {})
        return error.get("Code"), error.get("Message")
    raise AssertionError(f"expected the call to be rejected, but it succeeded and returned {result!r}")


def _history(cw, name: str) -> list[dict]:
    items: list[dict] = []
    for page in cw.get_paginator("describe_alarm_history").paginate(
        AlarmName=name, HistoryItemType="Action", AlarmTypes=["MetricAlarm"]
    ):
        items.extend(page["AlarmHistoryItems"])
    return items


def _poll(fetch, pred, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        last = fetch()
        if pred(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"timed out after {budget_s:.0f}s waiting for {what}; last={last!r}")
        time.sleep(5.0)


_MAX_ALARM_DRIVES = 5


def _newest_action_time(cw, name: str):
    """Timestamp of the newest Action history item for ``name``, or None when there is none."""
    stamps = [item["Timestamp"] for item in _history(cw, name)]
    return max(stamps) if stamps else None


def _drive_action_to_success(cw, name: str) -> str:
    """Drive OK -> ALARM at most _MAX_ALARM_DRIVES times until a new Action item reads Succeeded.

    CloudWatch's first SSM action can fail while the AWSServiceRoleForCloudWatchAlarms_ActionSSM
    service-linked role it minted is still propagating; each drive waits for the Action item
    that drive produced, newer than every earlier one, before reading its actionState.
    """
    states: list[str | None] = []
    for attempt in range(_MAX_ALARM_DRIVES):
        if attempt:
            cw.set_alarm_state(AlarmName=name, StateValue="OK", StateReason="sim2real reset")
            _poll(lambda: cw.describe_alarms(AlarmNames=[name])["MetricAlarms"][0]["StateValue"],
                  lambda v: v == "OK", 30.0, f"{name} to read OK before re-arming")
        seen = _newest_action_time(cw, name)
        cw.set_alarm_state(AlarmName=name, StateValue="ALARM", StateReason="sim2real forced")
        items = _poll(
            lambda: _history(cw, name),
            lambda h: any(seen is None or i["Timestamp"] > seen for i in h),
            60.0, f"{name}'s Action history to record drive {attempt + 1}",
        )
        newest = max(items, key=lambda i: i["Timestamp"])
        state = json.loads(newest["HistoryData"]).get("actionState")
        if state == "Succeeded":
            return state
        states.append(state)
    raise AssertionError(
        f"{name}'s SSM action did not succeed in {_MAX_ALARM_DRIVES} drives; states {states!r}"
    )


def _delete_alarm(cw, name: str) -> None:
    """Delete one alarm, tolerating only its absence."""
    try:
        cw.delete_alarms(AlarmNames=[name])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFound":
            raise


def _ops_items_for(ssm, since: datetime, alarm_name: str) -> list[dict]:
    """OpsItem summaries created since ``since`` that name this alarm anywhere in their fields."""
    out: list[dict] = []
    token = None
    while True:
        kwargs: dict[str, Any] = {
            "OpsItemFilters": [{
                "Key": "CreatedTime", "Operator": "GreaterThan",
                "Values": [since.strftime("%Y-%m-%dT%H:%M:%SZ")],
            }],
            "MaxResults": 50,
        }
        if token:
            kwargs["NextToken"] = token
        page = ssm.describe_ops_items(**kwargs)
        out.extend(s for s in page.get("OpsItemSummaries", []) if alarm_name in json.dumps(s, default=str))
        token = page.get("NextToken")
        if not token:
            return out


@tags(
    "axis:rejection",
    "cap:c4",
    "concern:e2e",
    "concern:negative-classes",
    "concern:representation",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """An opsitem alarm action with an out-of-range severity, an unrecognized category or a foreign
    region is rejected with its exact message before any OpsItem can exist; the boundary severity
    with no category is accepted and delivers a real OpsItem carrying no Category field.
    """
    cw = ctx.client("cloudwatch")
    ssm = ctx.client("ssm")
    since = datetime.now(timezone.utc) - timedelta(minutes=2)

    def _opsitem_action(severity: str, category: str | None) -> str:
        suffix = f"#CATEGORY={category}" if category else ""
        return f"arn:aws:ssm:{ctx.region}:{ctx.account}:opsitem:{severity}{suffix}"

    # ---- negative: severity one past the documented 1-4 range ------------------------------------ #
    sev_name = ctx.unique_name("sim2real-xsvc-cwssm-sev-")
    ctx.on_cleanup(lambda: _delete_alarm(cw, sev_name))
    got = _reject(lambda: cw.put_metric_alarm(
        AlarmName=sev_name, AlarmActions=[_opsitem_action("5", "Availability")],
        Tags=[{"Key": "sim2real", "Value": "cloudwatch__ssm"}], **_COMMON_ALARM_KWARGS,
    ))
    want = ("ValidationError", "Invalid Systems Manager action ARN. Invalid severity.")
    assert got == want, f"expected {want!r} for severity 5 (past the 1-4 range), got {got!r}"
    left = cw.describe_alarms(AlarmNames=[sev_name])["MetricAlarms"]
    assert not left, f"a rejected PutMetricAlarm must leave no alarm behind, found {left!r}"

    # ---- negative: a category outside the fixed enum --------------------------------------------- #
    cat_name = ctx.unique_name("sim2real-xsvc-cwssm-cat-")
    ctx.on_cleanup(lambda: _delete_alarm(cw, cat_name))
    got = _reject(lambda: cw.put_metric_alarm(
        AlarmName=cat_name, AlarmActions=[_opsitem_action("3", "NotARealCategory")],
        Tags=[{"Key": "sim2real", "Value": "cloudwatch__ssm"}], **_COMMON_ALARM_KWARGS,
    ))
    want = ("ValidationError", "Invalid Systems Manager action ARN. Invalid ‘CATEGORY’ value.")
    assert got == want, f"expected {want!r} for an unrecognized CATEGORY, got {got!r}"
    left = cw.describe_alarms(AlarmNames=[cat_name])["MetricAlarms"]
    assert not left, f"a rejected PutMetricAlarm must leave no alarm behind, found {left!r}"

    # ---- negative: a well-formed action naming a region other than the alarm's own --------------- #
    foreign_region = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    region_name = ctx.unique_name("sim2real-xsvc-cwssm-region-")
    ctx.on_cleanup(lambda: _delete_alarm(cw, region_name))
    action = f"arn:aws:ssm:{foreign_region}:{ctx.account}:opsitem:3#CATEGORY=Availability"
    got = _reject(lambda: cw.put_metric_alarm(
        AlarmName=region_name, AlarmActions=[action],
        Tags=[{"Key": "sim2real", "Value": "cloudwatch__ssm"}], **_COMMON_ALARM_KWARGS,
    ))
    want = ("ValidationError", f"Invalid region {foreign_region} specified. Only {ctx.region} is supported.")
    assert got == want, f"expected {want!r} for an action naming a foreign region, got {got!r}"
    left = cw.describe_alarms(AlarmNames=[region_name])["MetricAlarms"]
    assert not left, f"a rejected PutMetricAlarm must leave no alarm behind, found {left!r}"

    # ---- positive control: the boundary severity with NO category is legal and delivers --------- #
    ok_name = ctx.unique_name("sim2real-xsvc-cwssm-ok-")
    ctx.on_cleanup(lambda: _delete_ops_items(ssm, ok_name, since))
    cw.put_metric_alarm(
        AlarmName=ok_name, AlarmActions=[_opsitem_action("1", None)],
        Tags=[{"Key": "sim2real", "Value": "cloudwatch__ssm"}], **_COMMON_ALARM_KWARGS,
    )
    ctx.on_cleanup(lambda: _delete_alarm(cw, ok_name))
    stored = cw.describe_alarms(AlarmNames=[ok_name])["MetricAlarms"][0]
    assert stored["AlarmActions"] == [_opsitem_action("1", None)], (
        f"the opsitem ARN with no CATEGORY suffix must round-trip verbatim, got "
        f"{stored['AlarmActions']!r}"
    )

    _drive_action_to_success(cw, ok_name)
    found = _poll(lambda: _ops_items_for(ssm, since, ok_name), lambda f: len(f) >= 1, 180.0,
                  f"an OpsItem naming alarm {ok_name!r}")
    item = found[0]
    assert item.get("Severity") == "1", f"OpsItem severity {item.get('Severity')!r}, expected '1': {item!r}"
    assert "Category" not in item, (
        f"an opsitem action with no CATEGORY suffix must create an OpsItem with no Category field, "
        f"got {item.get('Category')!r}"
    )
    assert item.get("Status") == "Open", f"a fresh OpsItem must be Open, got {item.get('Status')!r}"


def _delete_ops_items(ssm, alarm_name: str, since: datetime) -> None:
    for item in _ops_items_for(ssm, since, alarm_name):
        try:
            ssm.delete_ops_item(OpsItemId=item["OpsItemId"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "OpsItemNotFoundException":
                raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
