"""deploy-pcs-queue-read-back-tag-update-then-queue-and-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-pcs-queue-read-back-tag-update-then-queue-and-stack-delete"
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


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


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


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_VPC_CIDR = "10.71.0.0/16"
_QUEUE_GONE = ("ResourceNotFoundException", "AWS PCS couldn't find the queue you specified.")
_CLUSTER_GONE = ("ResourceNotFoundException", "AWS PCS couldn't find the cluster you specified.")


def _template(cluster_name, queue_name, label, with_queue=True):
    """A VPC, one subnet, a small SLURM cluster on it and, unless dropped, a queue on the cluster."""
    resources = {
        "Net": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": _VPC_CIDR}},
        "NetSubnet": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Net"},
            "CidrBlock": {"Fn::Select": [0, {"Fn::Cidr": [{"Fn::GetAtt": ["Net", "CidrBlock"]}, 1, 8]}]},
            "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]},
        }},
        "Hpc": {"Type": "AWS::PCS::Cluster", "Properties": {
            "Name": cluster_name,
            "Scheduler": {"Type": "SLURM", "Version": "25.05"},
            "Size": "SMALL",
            "Networking": {
                "SubnetIds": [{"Ref": "NetSubnet"}],
                "SecurityGroupIds": [{"Fn::GetAtt": ["Net", "DefaultSecurityGroup"]}],
            },
        }},
    }
    outputs = {"ClusterId": {"Value": {"Fn::GetAtt": ["Hpc", "Id"]}}}
    if with_queue:
        resources["Jobs"] = {"Type": "AWS::PCS::Queue", "Properties": {
            "ClusterId": {"Fn::GetAtt": ["Hpc", "Id"]},
            "Name": queue_name,
            "Tags": {"sim2real-label": label},
        }}
        outputs.update({
            "QueueRef": {"Value": {"Ref": "Jobs"}},
            "QueueArn": {"Value": {"Fn::GetAtt": ["Jobs", "Arn"]}},
            "QueueId": {"Value": {"Fn::GetAtt": ["Jobs", "Id"]}},
            "QueueStatus": {"Value": {"Fn::GetAtt": ["Jobs", "Status"]}},
        })
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _listed_queues(pcs, cluster_id, name):
    """The cluster's queues named ``name``, read across every ListQueues page."""
    return [q for q in paginate(pcs, "list_queues", "queues", clusterIdentifier=cluster_id)
            if q["name"] == name]


def _want_tags(stack, stack_id, label):
    """The template tag, the propagated stack tag and CloudFormation's own aws:cloudformation tags."""
    return {"sim2real-label": label, "sim2real": stack, "aws:cloudformation:logical-id": "Jobs",
            "aws:cloudformation:stack-name": stack, "aws:cloudformation:stack-id": stack_id}


@tags("axis:happy-path", "cap:c4", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An AWS::PCS::Queue reads back through PCS with its Ref, Arn, Id, cluster and tags; a tag
    update keeps the same queue, dropping it from the template deletes it while the cluster keeps
    serving, and the stack delete then removes the cluster.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-pcs-queue.html
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-pcs-cluster.html
    """
    cf = ctx.client("cloudformation")
    pcs = ctx.client("pcs")
    stack = ctx.unique_name("sim2real-cfnpcsq-")
    cluster_name = ctx.unique_name("sim2real-pcsq-cl-")
    queue_name = ctx.unique_name("sim2real-q-")

    stack_id = create_stack(ctx, cf, stack, _template(cluster_name, queue_name, "first"))
    status = wait_stack(cf, stack_id, timeout_s=1500.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    cluster_id = out["ClusterId"]

    # Ref against an independent, paginated list of the cluster's queues.
    listed = until(lambda: _listed_queues(pcs, cluster_id, queue_name), bool)
    assert [q["arn"] for q in listed] == [out["QueueRef"]], (
        f"ListQueues named {len(listed)} queue(s) {[q['arn'] for q in listed]!r}; Ref {out['QueueRef']!r}"
    )
    queue = pcs.get_queue(clusterIdentifier=cluster_id, queueIdentifier=out["QueueId"])["queue"]
    got = {k: queue.get(k) for k in ("name", "id", "arn", "clusterId", "status",
                                     "computeNodeGroupConfigurations")}
    want = {"name": queue_name, "id": out["QueueId"], "arn": out["QueueRef"], "clusterId": cluster_id,
            "status": "ACTIVE", "computeNodeGroupConfigurations": []}
    assert got == want, f"GetQueue read {got!r}, expected {want!r}"
    assert (out["QueueArn"], out["QueueStatus"]) == (queue["arn"], queue["status"]), (
        f"GetAtt Arn/Status {(out['QueueArn'], out['QueueStatus'])!r} != PCS {(queue['arn'], queue['status'])!r}"
    )
    prefix = f"arn:{partition}:pcs:{ctx.region}:{ctx.account}:"
    assert queue["arn"].startswith(prefix), f"queue ARN does not start with the pcs ARN prefix: {queue['arn']!r}"
    by_name = pcs.get_queue(clusterIdentifier=cluster_name, queueIdentifier=queue_name)["queue"]
    assert by_name["id"] == out["QueueId"], f"queue by name has id {by_name['id']!r}, GetAtt Id {out['QueueId']!r}"
    queue_tags = pcs.list_tags_for_resource(resourceArn=queue["arn"]).get("tags", {})
    assert queue_tags == _want_tags(stack, stack_id, "first"), (
        f"queue tag keys {sorted(queue_tags)!r}, sim2real-label {queue_tags.get('sim2real-label')!r}"
    )

    # A Tags change updates in place: the same queue id carries the new value.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(cluster_name, queue_name, "second"))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "UPDATE_COMPLETE", f"tag update ended {status!r}"
    assert stack_outputs(cf, stack_id)["QueueId"] == out["QueueId"], "the tag update replaced the queue"
    retagged = until(lambda: pcs.list_tags_for_resource(resourceArn=queue["arn"]).get("tags", {}),
                     lambda t: t.get("sim2real-label") == "second")
    assert retagged == _want_tags(stack, stack_id, "second"), (
        f"updated queue tag keys {sorted(retagged)!r}, sim2real-label {retagged.get('sim2real-label')!r}"
    )

    # Child before parent: dropping only the queue removes it while the cluster still answers.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(cluster_name, queue_name, "second", with_queue=False))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "UPDATE_COMPLETE", f"queue-removing update ended {status!r}"
    until_raises(lambda: pcs.get_queue(clusterIdentifier=cluster_id, queueIdentifier=out["QueueId"]))
    expect_error(lambda: pcs.get_queue(clusterIdentifier=cluster_id, queueIdentifier=out["QueueId"]),
                 *_QUEUE_GONE)
    cluster = pcs.get_cluster(clusterIdentifier=cluster_id)["cluster"]
    assert (cluster["name"], cluster["status"]) == (cluster_name, "ACTIVE"), (
        f"cluster after the queue removal reads {(cluster['name'], cluster['status'])!r}"
    )
    left = _listed_queues(pcs, cluster_id, queue_name)
    assert left == [], f"the removed queue is still listed: {len(left)} entry(ies)"

    delete_stack(cf, stack_id)
    until_raises(lambda: pcs.get_cluster(clusterIdentifier=cluster_id))
    expect_error(lambda: pcs.get_cluster(clusterIdentifier=cluster_id), *_CLUSTER_GONE)
    expect_error(lambda: pcs.get_queue(clusterIdentifier=cluster_id, queueIdentifier=out["QueueId"]),
                 *_CLUSTER_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
