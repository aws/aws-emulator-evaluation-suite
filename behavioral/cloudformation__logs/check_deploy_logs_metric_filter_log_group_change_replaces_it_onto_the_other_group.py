"""deploy-logs-metric-filter-log-group-change-replaces-it-onto-the-other-group."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-logs-metric-filter-log-group-change-replaces-it-onto-the-other-group"
GROUP = "deploy"
SERVICES = ["cloudformation", "logs"]

_SETTLED = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}
_PATTERN = "[when, level=FAULT, code]"


def _template(first: str, second: str, filter_name: str, target: str, namespace: str) -> str:
    """Two log groups and one named metric filter attached to the group whose logical id is target."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "First": {"Type": "AWS::Logs::LogGroup",
                      "Properties": {"LogGroupName": first, "RetentionInDays": 1}},
            "Second": {"Type": "AWS::Logs::LogGroup",
                       "Properties": {"LogGroupName": second, "RetentionInDays": 1}},
            "Counter": {
                "Type": "AWS::Logs::MetricFilter",
                "Properties": {
                    "LogGroupName": {"Ref": target},
                    "FilterName": filter_name,
                    "FilterPattern": _PATTERN,
                    "MetricTransformations": [{
                        "MetricName": "FaultCodes", "MetricNamespace": namespace,
                        "MetricValue": "$code",
                    }],
                },
            },
        },
    })


def _settle(cfn, stack_id: str, attempts: int = 90) -> str:
    """Poll DescribeStacks by id until a terminal status (never a *_IN_PROGRESS one)."""
    status = ""
    for _ in range(attempts):
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _SETTLED:
            return status
        time.sleep(5)
    raise AssertionError(f"stack {stack_id!r} still {status!r} after polling")


def _change_set_ready(cfn, cs_id: str, attempts: int = 60) -> dict:
    """Poll DescribeChangeSet until its own status leaves CREATE_PENDING/CREATE_IN_PROGRESS."""
    desc: dict = {}
    for _ in range(attempts):
        desc = cfn.describe_change_set(ChangeSetName=cs_id)
        if desc["Status"] not in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
            return desc
        time.sleep(3)
    raise AssertionError(f"change set never settled; last status {desc.get('Status')!r}")


def _delete_stack(cfn, stack_id: str) -> None:
    """Delete the stack and wait; raise unless it reaches DELETE_COMPLETE."""
    try:
        cfn.delete_stack(StackName=stack_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationError":
            raise
        return
    status = _settle(cfn, stack_id)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _filters_named(logs, group: str, name: str) -> list[dict]:
    """The group's metric filters whose name is exactly ``name``, across every page."""
    found = []
    for page in logs.get_paginator("describe_metric_filters").paginate(
            logGroupName=group, filterNamePrefix=name):
        found.extend(f for f in page["metricFilters"] if f["filterName"] == name)
    return found


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """Pointing a named AWS::Logs::MetricFilter at another log group is a replacement: the change
    set says so, and afterwards the filter lives only on the new group with its pattern intact.
    """
    cfn = ctx.client("cloudformation")
    logs = ctx.client("logs")
    stack = ctx.unique_name("sim2real-xsvc-mfmove-")
    first, second = f"{stack}-first", f"{stack}-second"
    filter_name = f"{stack}-faults"
    namespace = f"sim2real/{stack}"

    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=_template(first, second, filter_name, "First", namespace),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _delete_stack(cfn, sid))
    status = _settle(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"initial stack ended {status!r}"
    assert [f["filterPattern"] for f in _filters_named(logs, first, filter_name)] == [_PATTERN], (
        f"the filter must start on {first!r}: {_filters_named(logs, first, filter_name)!r}"
    )

    cs_id = cfn.create_change_set(
        StackName=stack_id, ChangeSetName="move-counter", ChangeSetType="UPDATE",
        TemplateBody=_template(first, second, filter_name, "Second", namespace),
    )["Id"]
    cs = _change_set_ready(cfn, cs_id)
    assert cs["Status"] == "CREATE_COMPLETE", f"change set ended {cs['Status']!r}"
    changes = [(c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"],
                c["ResourceChange"].get("Replacement")) for c in cs["Changes"]]
    assert changes == [("Counter", "Modify", "True")], (
        f"only the filter changes and it must be replaced; the change set lists {changes!r}"
    )
    details = [(d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
               for d in cs["Changes"][0]["ResourceChange"]["Details"]]
    assert ("LogGroupName", "Always") in details, (
        f"LogGroupName must always require recreation; change details {details!r}"
    )

    cfn.execute_change_set(ChangeSetName=cs_id)
    status = _settle(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", f"the move ended {status!r}"

    assert _filters_named(logs, first, filter_name) == [], (
        f"the replaced filter must be gone from {first!r}: {_filters_named(logs, first, filter_name)!r}"
    )
    moved = _filters_named(logs, second, filter_name)
    assert len(moved) == 1, f"exactly one filter {filter_name!r} must sit on {second!r}: {moved!r}"
    assert moved[0]["filterPattern"] == _PATTERN, f"moved pattern {moved[0]['filterPattern']!r}"
    transforms = [(t["metricName"], t["metricNamespace"], t["metricValue"])
                  for t in moved[0]["metricTransformations"]]
    assert transforms == [("FaultCodes", namespace, "$code")], f"moved transformations {transforms!r}"

    sample = ["2026-01-01T00:00:00Z FAULT 503", "2026-01-01T00:00:01Z OK 200"]
    hits = logs.test_metric_filter(filterPattern=moved[0]["filterPattern"],
                                   logEventMessages=sample)["matches"]
    assert [(m["eventNumber"], m["extractedValues"].get("$code")) for m in hits] == [(1, "503")], (
        f"the moved filter's pattern must pick out only the FAULT line and its code: {hits!r}"
    )

    physical = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Counter")
    assert physical["StackResourceDetail"]["PhysicalResourceId"] == filter_name, (
        f"the filter's physical id is {physical['StackResourceDetail']['PhysicalResourceId']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
