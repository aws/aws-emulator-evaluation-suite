"""deploy-anomaly-detector-metric-characteristics-replacement-leaves-no-detector."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-anomaly-detector-metric-characteristics-replacement-leaves-no-detector"
GROUP = "deploy"
SERVICES = ["cloudformation", "cloudwatch"]

_SETTLED = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})


def _budget(ctx, fallback: float = 600.0) -> float:
    """Seconds a single stack wait may take: what the runner has left, else ``fallback``."""
    left = ctx.time_left()
    return fallback if left is None else max(60.0, min(fallback, left - 60.0))


def _await_stack(cf, stack_id: str, budget_s: float) -> str:
    """Read the stack status every 2 s until it is one of the settled statuses."""
    stop = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _SETTLED:
            return status
        if time.monotonic() > stop:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_stack(cf, name: str, box: dict) -> None:
    """Delete the stack this check made and raise unless it reaches DELETE_COMPLETE."""
    stack_id = box.get("id")
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except ClientError as exc:
            if exc.response["Error"]["Message"] == f"Stack with id {name} does not exist":
                return
            raise
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS"):
        _await_stack(cf, stack_id, 600.0)
    cf.delete_stack(StackName=stack_id)
    final = _await_stack(cf, stack_id, 600.0)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack {name} ended {final!r} on delete")


def _template(namespace: str, spikes: bool) -> str:
    return json.dumps({
        "Resources": {
            "Band": {
                "Type": "AWS::CloudWatch::AnomalyDetector",
                "Properties": {
                    "SingleMetricAnomalyDetector": {
                        "Namespace": namespace, "MetricName": "QueueDepth", "Stat": "Average",
                        "Dimensions": [{"Name": "Queue", "Value": "orders"}],
                    },
                    "MetricCharacteristics": {"PeriodicSpikes": spikes},
                },
            },
        },
    })


def _detectors(cw, namespace: str) -> list:
    """Every anomaly detector CloudWatch holds in ``namespace``, across pages."""
    found, token = [], None
    while True:
        kw = {"Namespace": namespace, "MetricName": "QueueDepth"}
        if token:
            kw["NextToken"] = token
        page = cw.describe_anomaly_detectors(**kw)
        found.extend(page["AnomalyDetectors"])
        token = page.get("NextToken")
        if not token:
            return found


def _stays_empty(cw, namespace: str, budget_s: float) -> list:
    """Poll until three reads in a row find no detector; return the last read (empty on success)."""
    stop, quiet, seen = time.monotonic() + budget_s, 0, []
    while quiet < 3:
        seen = _detectors(cw, namespace)
        quiet = quiet + 1 if not seen else 0
        if quiet < 3:
            if time.monotonic() > stop:
                return seen
            time.sleep(2)
    return seen


def _physical_id(cf, stack_id: str) -> str:
    """The detector's generated Id, checked to be the logical id and a random suffix CloudFormation mints."""
    pid = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Band"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert re.match(r"^Band-[A-Za-z0-9]{8,}$", pid), (
        f"the detector's physical id is not Band-<suffix>: {len(pid)} chars"
    )
    return pid


def _replacement_flag(cf, stack_id: str, namespace: str) -> str:
    """The Replacement CloudFormation predicts for the Band resource in a change set to spikes=True."""
    cs = cf.create_change_set(StackName=stack_id, ChangeSetName="sim2real-spikes",
                              TemplateBody=_template(namespace, True))
    stop = time.monotonic() + 120
    while True:
        desc = cf.describe_change_set(ChangeSetName=cs["Id"])
        if desc["Status"] in ("CREATE_COMPLETE", "FAILED"):
            break
        if time.monotonic() > stop:
            raise AssertionError(f"change set still {desc['Status']!r} after 120s")
        time.sleep(2)
    assert desc["Status"] == "CREATE_COMPLETE", f"change set ended {desc['Status']!r}"
    changes = [c["ResourceChange"] for c in desc["Changes"]]
    cf.delete_change_set(ChangeSetName=cs["Id"])
    assert [c["LogicalResourceId"] for c in changes] == ["Band"], f"changes {changes!r}"
    return changes[0]["Replacement"]


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing MetricCharacteristics on a stack's AnomalyDetector replaces it under a new physical id;
    the replacement shares the metric's identity, so the cleanup delete leaves CloudWatch none.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-cloudwatch-anomalydetector.html
    """
    cf = ctx.client("cloudformation")
    cw = ctx.client("cloudwatch")
    stack = ctx.unique_name("sim2real-xsvc-adchar-")
    namespace = ctx.unique_name("Sim2RealBandChar")

    box: dict = {}
    ctx.on_cleanup(lambda: _remove_stack(cf, stack, box))
    box["id"] = cf.create_stack(StackName=stack, TemplateBody=_template(namespace, False),
                                Tags=[{"Key": "sim2real", "Value": stack}])["StackId"]
    assert re.match(r"^arn:aws[a-z-]*:cloudformation:", box["id"]), f"StackId {box['id']!r}"
    status = _await_stack(cf, box["id"], _budget(ctx))
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}"
    before = _physical_id(cf, box["id"])
    held = _detectors(cw, namespace)
    assert [d["MetricCharacteristics"] for d in held] == [{"PeriodicSpikes": False}], (
        f"after create CloudWatch holds {held!r}"
    )

    flag = _replacement_flag(cf, box["id"], namespace)
    assert flag in ("True", "Conditional"), (
        f"the change set predicts Replacement={flag!r} for MetricCharacteristics, expected a replacement"
    )

    cf.update_stack(StackName=box["id"], TemplateBody=_template(namespace, True))
    status = _await_stack(cf, box["id"], _budget(ctx))
    assert status == "UPDATE_COMPLETE", f"the MetricCharacteristics update ended {status!r}"
    after = _physical_id(cf, box["id"])
    assert after != before, f"physical id stayed {after!r}: no replacement happened"
    held = _stays_empty(cw, namespace, _budget(ctx, 120.0))
    assert held == [], f"after the replacement CloudWatch holds {held!r}"

    cf.delete_stack(StackName=box["id"])
    status = _await_stack(cf, box["id"], _budget(ctx))
    assert status == "DELETE_COMPLETE", f"stack delete ended {status!r}"
    left = _detectors(cw, namespace)
    assert left == [], f"the stack delete left detectors {left!r}"
    events = [e["ResourceStatus"] for p in cf.get_paginator("describe_stack_events").paginate(
        StackName=box["id"]) for e in p["StackEvents"] if e["LogicalResourceId"] == "Band"]
    assert "DELETE_FAILED" not in events, f"Band events include a failed delete: {events!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
