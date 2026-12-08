"""deploy-pcs-queue-name-over-maximum-length-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-pcs-queue-name-over-maximum-length-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "pcs"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})


_DELETE_BUDGET_S = 1500.0  # per stack, long enough for the PCS cluster delete inside it


_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


# ---- Check-specific: the template, then run(). ----

_VPC_CIDR = "10.72.0.0/16"
# The masked handler reason PCS returns for a 26-character queue name.
_REJECTED = (
    "1 validation error detected: Value at 'queueName' failed to satisfy constraint: "
    "Member must have length less than or equal to 25 "
    "(Service: Pcs, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
    "InvalidRequest",
)


def _template(cluster_name, queue_name=None):
    """A VPC, one subnet and a small SLURM cluster; with ``queue_name``, a queue on the cluster."""
    resources = {
        "Lan": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": _VPC_CIDR}},
        "LanSubnet": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Lan"},
            "CidrBlock": {"Fn::Select": [0, {"Fn::Cidr": [{"Fn::GetAtt": ["Lan", "CidrBlock"]}, 1, 8]}]},
            "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]},
        }},
        "Sched": {"Type": "AWS::PCS::Cluster", "Properties": {
            "Name": cluster_name,
            "Scheduler": {"Type": "SLURM", "Version": "25.05"},
            "Size": "SMALL",
            "Networking": {
                "SubnetIds": [{"Ref": "LanSubnet"}],
                "SecurityGroupIds": [{"Fn::GetAtt": ["Lan", "DefaultSecurityGroup"]}],
            },
        }},
    }
    outputs = {"ClusterId": {"Value": {"Fn::GetAtt": ["Sched", "Id"]}}}
    if queue_name is not None:
        resources["Line"] = {"Type": "AWS::PCS::Queue", "Properties": {
            "ClusterId": {"Fn::GetAtt": ["Sched", "Id"]}, "Name": queue_name,
        }}
        outputs["QueueId"] = {"Value": {"Fn::GetAtt": ["Line", "Id"]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _queue_names(pcs, cluster_id):
    return sorted(q["name"] for q in paginate(pcs, "list_queues", "queues", clusterIdentifier=cluster_id))


@tags("axis:rejection", "cap:c4", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An update adding an AWS::PCS::Queue named one character past the 25-character maximum fails
    with PCS's refusal and rolls back leaving the cluster queue-free; the same update with a
    25-character name then adds the queue.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-pcs-queue.html
    Reference: https://docs.aws.amazon.com/pcs/latest/APIReference/API_CreateQueue.html
    """
    cf = ctx.client("cloudformation")
    pcs = ctx.client("pcs")
    stack = ctx.unique_name("sim2real-cfnpcsn-")
    cluster_name = ctx.unique_name("sim2real-pcsn-cl-")
    good = ctx.unique_name("sim2real-qn-") + "x"
    bad = good + "z"
    assert (len(good), len(bad)) == (25, 26), f"queue name lengths {(len(good), len(bad))!r}"

    stack_id = create_stack(ctx, cf, stack, _template(cluster_name))
    status = wait_stack(cf, stack_id, timeout_s=1500.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    cluster_id = stack_outputs(cf, stack_id)["ClusterId"]

    cf.update_stack(StackName=stack_id, TemplateBody=_template(cluster_name, bad))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"update with a 26-character name ended {status!r}"
    reason = failed_reason(stack_events(cf, stack_id), "Line")
    got = handler_reason(reason, ctx.account, bad, cluster_id, cluster_name)
    assert got == _REJECTED, f"handler reason {got!r}, expected {_REJECTED!r}"
    names = _queue_names(pcs, cluster_id)
    assert names == [], f"the cluster lists queues after the refused add: {names!r}"
    assert "QueueId" not in stack_outputs(cf, stack_id), "the rolled-back stack still outputs a queue"

    # Restore: the identical update with the name one character shorter succeeds.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(cluster_name, good))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "UPDATE_COMPLETE", f"update with a 25-character name ended {status!r}"
    queue_id = stack_outputs(cf, stack_id)["QueueId"]
    names = until(lambda: _queue_names(pcs, cluster_id), bool)
    assert names == [good], f"the cluster lists {names!r}, expected the 25-character queue"
    queue = pcs.get_queue(clusterIdentifier=cluster_id, queueIdentifier=queue_id)["queue"]
    assert (queue["name"], queue["status"]) == (good, "ACTIVE"), (
        f"GetQueue read {(queue['name'], queue['status'])!r}"
    )

    delete_stack(cf, stack_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
