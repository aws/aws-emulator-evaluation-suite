"""deploy-dashboard-empty-tag-value-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-dashboard-empty-tag-value-rejected"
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


def _template(dashboard: str, value: str) -> str:
    body = json.dumps({"widgets": [{"type": "text", "x": 0, "y": 0, "width": 6, "height": 3,
                                    "properties": {"markdown": "latency"}}]})
    return json.dumps({
        "Resources": {
            "Board": {
                "Type": "AWS::CloudWatch::Dashboard",
                "Properties": {"DashboardName": dashboard, "DashboardBody": body,
                               "Tags": [{"Key": "stage", "Value": value}]},
            },
        },
    })


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _events(cf, stack_id: str) -> list:
    """(logical id, status) of every stack event, oldest first."""
    pages = cf.get_paginator("describe_stack_events").paginate(StackName=stack_id)
    return [(e["LogicalResourceId"], e["ResourceStatus"]) for p in pages for e in p["StackEvents"]][::-1]


def _launch(ctx, cf, stack: str, template: str) -> str:
    box: dict = {}
    ctx.on_cleanup(lambda: _remove_stack(cf, stack, box))
    box["id"] = cf.create_stack(StackName=stack, TemplateBody=template,
                                Tags=[{"Key": "sim2real", "Value": stack}])["StackId"]
    assert re.match(r"^arn:aws[a-z-]*:cloudformation:", box["id"]), f"StackId {box['id']!r}"
    return box["id"]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Dashboard tag with an empty Value fails the stack before the dashboard is provisioned, so no
    dashboard exists; the same template with a one-character Value deploys and tags the dashboard.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-cloudwatch-dashboard.html
    """
    cf = ctx.client("cloudformation")
    cw = ctx.client("cloudwatch")
    dashboard = ctx.unique_name("sim2real-xsvc-dashempty-board-")

    bad_name = ctx.unique_name("sim2real-xsvc-dashempty-bad-")
    bad = _launch(ctx, cf, bad_name, _template(dashboard, ""))
    status = _await_stack(cf, bad, _budget(ctx))
    assert status == "ROLLBACK_COMPLETE", f"an empty tag Value ended {status!r}"
    events = _events(cf, bad)
    board = [ev for ev in events if ev[0] == "Board"]
    assert board == [], f"the refused Dashboard reached provisioning: {board!r}"
    stack_failed = [ev for ev in events if ev[1] == "CREATE_FAILED"]
    assert stack_failed == [(bad_name, "CREATE_FAILED")], (
        f"expected one stack-level CREATE_FAILED, events were {events!r}"
    )
    absent = _refusal(lambda: cw.get_dashboard(DashboardName=dashboard))
    assert absent == ("ResourceNotFound", f"Dashboard {dashboard} does not exist"), (
        f"the refused dashboard reads as {absent!r}"
    )

    good_name = ctx.unique_name("sim2real-xsvc-dashempty-good-")
    good = _launch(ctx, cf, good_name, _template(dashboard, "b"))
    status = _await_stack(cf, good, _budget(ctx))
    assert status == "CREATE_COMPLETE", f"the same template with Value 'b' ended {status!r}"
    arn = cw.get_dashboard(DashboardName=dashboard)["DashboardArn"]
    live = {t["Key"]: t["Value"] for t in cw.list_tags_for_resource(ResourceARN=arn)["Tags"]}
    assert live.get("stage") == "b", f"the deployed dashboard's tags are {live!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
