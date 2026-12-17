"""cloudformation-query-reports-deleted-stack."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudformation-query-reports-deleted-stack"
GROUP = "data-plane"
SERVICES = ["resource-groups"]

_TEMPLATE = json.dumps(
    {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Channel": {"Type": "AWS::SQS::Queue"}},
    }
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_stack(cfn, stack_id: str, attempts: int) -> None:
    cfn.delete_stack(StackName=stack_id)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": attempts}
    )


def _settled(ctx, read, done, budget_s: float = 180.0):
    """Re-read ``read()`` every 2 s until ``done(result)`` holds or the budget ends; return the last read."""
    left = ctx.time_left()
    cap = budget_s if left is None else max(5.0, min(budget_s, left - 60.0))
    stop = time.monotonic() + cap
    result = read()
    while not done(result) and time.monotonic() < stop:
        time.sleep(2.0)
        result = read()
    return result


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A stack-based group resolves its stack's queue while the stack exists, and once the stack is
    deleted ListGroupResources answers with a QueryErrors entry for the stack and no members.
    """
    cfn = ctx.client("cloudformation")
    rg = ctx.client("resource-groups")

    stack_name = ctx.unique_name("sim2real-rgstk-")
    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_TEMPLATE, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["StackId"]
    ctx.on_cleanup(lambda: _delete_stack(cfn, stack_id, 25))
    cfn.get_waiter("stack_create_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    queue_url = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Channel")[
        "StackResourceDetail"
    ]["PhysicalResourceId"]

    group = ctx.unique_name("sim2real-rgstk-grp-")
    query = {
        "Type": "CLOUDFORMATION_STACK_1_0",
        "Query": json.dumps({"ResourceTypeFilters": ["AWS::AllSupported"], "StackIdentifier": stack_id}),
    }
    rg.create_group(Name=group, ResourceQuery=query, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: rg.delete_group(Group=group), "NotFoundException"))

    queue_name = queue_url.rstrip("/").rsplit("/", 1)[-1]
    live = _settled(
        ctx,
        lambda: rg.list_group_resources(Group=group),
        lambda r: not r.get("QueryErrors")
        and any(m["Identifier"]["ResourceArn"].endswith(":" + queue_name) for m in r["Resources"]),
    )
    assert live.get("QueryErrors", []) == [], f"a live stack should resolve cleanly: {live['QueryErrors']!r}"
    live_types = {r["Identifier"]["ResourceType"] for r in live["Resources"]}
    live_names = {r["Identifier"]["ResourceArn"].rsplit(":", 1)[-1] for r in live["Resources"]}
    assert live_types == {"AWS::SQS::Queue"} and live_names == {queue_name}, (
        f"the live stack should resolve to its one queue {queue_name!r}; got {live['Resources']!r}"
    )

    _delete_stack(cfn, stack_id, 90)

    gone = _settled(
        ctx,
        lambda: rg.list_group_resources(Group=group),
        lambda r: not r["Resources"] and bool(r.get("QueryErrors")),
    )
    assert gone["Resources"] == [], f"a deleted stack should resolve no members, got {gone['Resources']!r}"
    errors = gone.get("QueryErrors", [])
    assert len(errors) == 1, f"expected one QueryErrors entry for the deleted stack, got {errors!r}"
    assert errors[0].get("ErrorCode") == "CLOUDFORMATION_STACK_INACTIVE", (
        f"deleted stack reported {errors[0].get('ErrorCode')!r}"
    )
    inactive = (
        "The specified CloudFormation stack cannot have the following statuses: "
        "DELETE_COMPLETE, ROLLBACK_COMPLETE, CREATE_FAILED."
    )
    assert errors[0].get("Message") == inactive, (
        f"deleted stack message was {errors[0].get('Message')!r}"
    )

    still = rg.get_group_query(Group=group)["GroupQuery"]["ResourceQuery"]
    assert json.loads(still["Query"])["StackIdentifier"] == stack_id, (
        f"the group's query should still name the deleted stack, got {still!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
