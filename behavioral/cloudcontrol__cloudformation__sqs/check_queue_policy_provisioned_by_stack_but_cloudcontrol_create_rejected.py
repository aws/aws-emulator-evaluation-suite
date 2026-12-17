"""queue-policy-provisioned-by-stack-but-cloudcontrol-create-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "queue-policy-provisioned-by-stack-but-cloudcontrol-create-rejected"
GROUP = "cloudcontrol"
SERVICES = ["cloudcontrol", "cloudformation", "sqs"]

_LEGACY = "AWS::SQS::QueuePolicy"
_QUEUE = "AWS::SQS::Queue"
_NO_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0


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


def _refused(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn`` meets; an answered call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _settled(cc, token: str, budget_s: float = 180.0) -> dict:
    """The ProgressEvent of a Cloud Control request once it leaves PENDING and IN_PROGRESS."""
    deadline = time.monotonic() + budget_s
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] not in ("PENDING", "IN_PROGRESS"):
            return event
        if time.monotonic() > deadline:
            raise AssertionError(f"request still {event['OperationStatus']!r} after {budget_s}s")
        time.sleep(2)


def _drop_queue(sqs, name: str):
    """Cleanup deleting the queue called ``name``; a queue that never existed is already gone."""

    def drop() -> None:
        try:
            url = sqs.get_queue_url(QueueName=name)["QueueUrl"]
            sqs.delete_queue(QueueUrl=url)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _NO_QUEUE:
                raise

    return drop


def _queue_policy(sqs, url: str):
    """The queue's Policy attribute parsed, or None when the queue carries none."""
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["Policy"]).get("Attributes", {})
    return json.loads(attrs["Policy"]) if "Policy" in attrs else None


def _grant(account_root: str, queue_arn: str) -> dict:
    """A policy letting only this account send to its own queue."""
    return {
        "Version": "2012-10-17",
        "Statement": [{"Sid": "OwnAccountSend", "Effect": "Allow",
                       "Principal": {"AWS": account_root},
                       "Action": "sqs:SendMessage", "Resource": queue_arn}],
    }


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Cloud Control refuses CreateResource and ListResources for the NON_PROVISIONABLE
    AWS::SQS::QueuePolicy, leaving the queue policy-free, while a CloudFormation stack declaring the
    same type attaches the policy SQS then serves, and removes it again when the stack is deleted.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-types.html
    """
    cc = ctx.client("cloudcontrol")
    cf = ctx.client("cloudformation")
    sqs = ctx.client("sqs")

    kinds = {t: cf.describe_type(Type="RESOURCE", TypeName=t)["ProvisioningType"]
             for t in (_LEGACY, _QUEUE)}
    assert kinds == {_LEGACY: "NON_PROVISIONABLE", _QUEUE: "FULLY_MUTABLE"}, (
        f"registry provisioning types: {kinds!r}"
    )

    # The provisionable neighbour type goes through Cloud Control and lands in SQS.
    name = ctx.unique_name("sim2real-xsvc-ccqp-")
    ctx.on_cleanup(_drop_queue(sqs, name))
    started = cc.create_resource(TypeName=_QUEUE, DesiredState=json.dumps(
        {"QueueName": name, "Tags": [{"Key": "sim2real", "Value": name}]}))
    token = started["ProgressEvent"]["RequestToken"]
    assert isinstance(token, str) and re.fullmatch(r"[-A-Za-z0-9+/=]{1,128}", token), (
        f"RequestToken {token!r}"
    )
    event = _settled(cc, token)
    assert event["OperationStatus"] == "SUCCESS", f"the queue create ended {event!r}"
    url = sqs.get_queue_url(QueueName=name)["QueueUrl"]
    assert event.get("Identifier") == url and url.endswith(f"/{ctx.account}/{name}"), (
        f"Cloud Control named the queue {event.get('Identifier')!r}; SQS resolves it to {url!r}"
    )
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}",
                        queue_arn), f"queue ARN {queue_arn!r}"
    partition = queue_arn.split(":")[1]
    policy = _grant(f"arn:{partition}:iam::{ctx.account}:root", queue_arn)

    got = _refused(lambda: cc.create_resource(TypeName=_LEGACY, DesiredState=json.dumps(
        {"Queues": [url], "PolicyDocument": policy})))
    want = ("UnsupportedActionException", f"Resource type {_LEGACY} does not support CREATE action")
    assert got == want, f"CreateResource of {_LEGACY}: expected {want!r}, got {got!r}"
    got = _refused(lambda: cc.list_resources(TypeName=_LEGACY))
    want = ("UnsupportedActionException", f"Resource type {_LEGACY} does not support LIST action")
    assert got == want, f"ListResources of {_LEGACY}: expected {want!r}, got {got!r}"
    held = _queue_policy(sqs, url)
    assert held is None, f"the refused create left the queue with policy {held!r}"

    # The same type declared in a stack is provisioned by CloudFormation onto the same queue.
    template = json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"QueueUrl": {"Type": "String"}},
        "Resources": {"Grant": {"Type": _LEGACY, "Properties": {
            "Queues": [{"Ref": "QueueUrl"}], "PolicyDocument": policy}}},
    })
    stack = ctx.unique_name("sim2real-xsvc-ccqp-stack-")
    stack_id = create_stack(ctx, cf, stack, template,
                            Parameters=[{"ParameterKey": "QueueUrl", "ParameterValue": url}])
    assert re.fullmatch(rf"arn:[^:]+:cloudformation:{re.escape(ctx.region)}:{ctx.account}:"
                        rf"stack/{re.escape(stack)}/[0-9a-f-]+", stack_id), f"StackId {stack_id!r}"
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"the policy stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    served = until(lambda: _queue_policy(sqs, url), lambda p: p is not None)
    assert served == policy, f"SQS serves policy {served!r}, the stack declared {policy!r}"

    delete_stack(cf, stack_id)
    after = until(lambda: _queue_policy(sqs, url), lambda p: p is None)
    assert after is None, f"after the stack delete the queue still holds {after!r}"
    alive = sqs.get_queue_url(QueueName=name)["QueueUrl"]
    assert alive == url, f"the queue resolves to {alive!r} after its policy stack is gone"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
