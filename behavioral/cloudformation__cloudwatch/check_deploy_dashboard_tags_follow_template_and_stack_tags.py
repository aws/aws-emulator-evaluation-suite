"""deploy-dashboard-tags-follow-template-and-stack-tags."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-dashboard-tags-follow-template-and-stack-tags"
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


def _template(dashboard: str, tag_rows: list) -> str:
    body = json.dumps({"widgets": [{"type": "text", "x": 0, "y": 0, "width": 6, "height": 3,
                                    "properties": {"markdown": "queue health"}}]})
    return json.dumps({
        "Resources": {
            "Board": {
                "Type": "AWS::CloudWatch::Dashboard",
                "Properties": {"DashboardName": dashboard, "DashboardBody": body, "Tags": tag_rows},
            },
        },
    })


def _tags_of(cw, arn: str) -> dict:
    return {t["Key"]: t["Value"] for t in cw.list_tags_for_resource(ResourceARN=arn)["Tags"]}


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's Dashboard carries its template tags and the stack's own tags, and an update that
    drops a template tag untags the same dashboard in place; deleting the stack removes it.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-cloudwatch-dashboard.html
    """
    cf = ctx.client("cloudformation")
    cw = ctx.client("cloudwatch")
    stack = ctx.unique_name("sim2real-xsvc-dashtag-")
    dashboard = ctx.unique_name("sim2real-xsvc-dashtag-board-")
    stack_tags = [{"Key": "sim2real", "Value": stack}, {"Key": "cost-centre", "Value": "c42"}]
    both = [{"Key": "owner", "Value": "metrics-team"}, {"Key": "tier", "Value": "gold"}]

    box: dict = {}
    ctx.on_cleanup(lambda: _remove_stack(cf, stack, box))
    box["id"] = cf.create_stack(StackName=stack, TemplateBody=_template(dashboard, both),
                                Tags=stack_tags)["StackId"]
    assert re.match(r"^arn:aws[a-z-]*:cloudformation:", box["id"]), f"StackId {box['id']!r}"
    status = _await_stack(cf, box["id"], _budget(ctx))
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}"

    arn = cw.get_dashboard(DashboardName=dashboard)["DashboardArn"]
    assert re.match(rf"^arn:aws[a-z-]*:cloudwatch::{ctx.account}:dashboard/{re.escape(dashboard)}$",
                    arn), f"DashboardArn {arn!r}"
    created = _tags_of(cw, arn)
    want = {"owner": "metrics-team", "tier": "gold", "cost-centre": "c42", "sim2real": stack}
    assert {k: created.get(k) for k in want} == want, f"dashboard tags after create: {created!r}"
    assert created.get("aws:cloudformation:stack-name") == stack, (
        f"stack-name system tag is {created.get('aws:cloudformation:stack-name')!r}"
    )

    cf.update_stack(StackName=box["id"], Tags=stack_tags,
                    TemplateBody=_template(dashboard, [{"Key": "owner", "Value": "metrics-team"}]))
    status = _await_stack(cf, box["id"], _budget(ctx))
    assert status == "UPDATE_COMPLETE", f"dropping a template tag ended {status!r}"
    assert cw.get_dashboard(DashboardName=dashboard)["DashboardArn"] == arn, "dashboard was replaced"
    updated = _tags_of(cw, arn)
    assert "tier" not in updated, f"the dropped template tag is still on the dashboard: {updated!r}"
    want.pop("tier")
    assert {k: updated.get(k) for k in want} == want, f"dashboard tags after update: {updated!r}"

    cf.delete_stack(StackName=box["id"])
    status = _await_stack(cf, box["id"], _budget(ctx))
    assert status == "DELETE_COMPLETE", f"stack delete ended {status!r}"
    gone = _refusal(lambda: cw.get_dashboard(DashboardName=dashboard))
    assert gone == ("ResourceNotFound", f"Dashboard {dashboard} does not exist"), f"reading the deleted dashboard gave {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
