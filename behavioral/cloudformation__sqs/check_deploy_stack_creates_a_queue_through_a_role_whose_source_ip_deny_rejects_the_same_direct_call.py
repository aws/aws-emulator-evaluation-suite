"""deploy-stack-creates-a-queue-through-a-role-whose-source-ip-deny-rejects-the-same-direct-call."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-stack-creates-a-queue-through-a-role-whose-source-ip-deny-rejects-the-same-direct-call"
GROUP = "deploy"
SERVICES = ["cloudformation", "sqs"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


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


# ---- Check-specific ----


def _expect_identity_deny(fn, undo):
    """Assert ``fn()`` is refused AccessDenied for sqs:createqueue by an identity-policy deny.

    The principal and resource ARNs in the message are run-specific, so only their shape is read.
    """
    try:
        result = fn()
    except ClientError as exc:
        code, msg = exc.response["Error"].get("Code"), exc.response["Error"].get("Message", "")
        assert code == "AccessDenied", f"expected AccessDenied, got {(code, msg)!r}"
        assert msg.startswith("User: arn:") and msg.endswith(
            " with an explicit deny in an identity-based policy"), (
            f"AccessDenied message does not name an identity-based explicit deny: {msg!r}")
        assert " is not authorized to perform: sqs:createqueue on resource: arn:" in msg, (
            f"AccessDenied message does not name sqs:createqueue on a queue: {msg!r}")
        return
    undo(result)
    raise AssertionError(f"expected AccessDenied but the call succeeded: {result!r}")

_NO_QUEUE = ("AWS.SimpleQueueService.NonExistentQueue", "The specified queue does not exist.")
_ATTEMPTS = 10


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


def _retry_denied(fn):
    """``fn()`` once a freshly written role or policy is in force; AccessDenied backs off, bounded."""
    for attempt in range(_ATTEMPTS):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDenied", "AccessDeniedException"):
                raise
            if attempt == _ATTEMPTS - 1:
                raise
        # IAM exposes no condition to poll for a new role or policy taking effect.
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _role_policy(partition, region, account, prefix, cidrs):
    queues = f"arn:{partition}:sqs:{region}:{account}:{prefix}*"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "ManageOwnQueues", "Effect": "Allow",
             "Action": ["sqs:CreateQueue", "sqs:DeleteQueue", "sqs:GetQueueAttributes",
                        "sqs:SetQueueAttributes", "sqs:TagQueue", "sqs:UntagQueue",
                        "sqs:ListQueueTags"],
             "Resource": queues},
            {"Sid": "NoCreateFromCallerAddress", "Effect": "Deny",
             "Action": "sqs:CreateQueue", "Resource": queues,
             "Condition": {"IpAddress": {"aws:SourceIp": cidrs}}},
        ],
    })


def _template(queue_name):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Queue": {"Type": "AWS::SQS::Queue", "Properties": {
            "QueueName": queue_name, "VisibilityTimeout": 40,
        }}},
        "Outputs": {"QueueUrl": {"Value": {"Ref": "Queue"}}},
    })


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:deploy", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """CloudFormation calls SQS from its own address, so a role's aws:SourceIp deny on the caller's
    address refuses the role's direct CreateQueue yet lets a stack run under that role create one.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/control-access-with-iam.html
    """
    cf = ctx.client("cloudformation")
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]
    prefix = ctx.unique_name("sim2real-xsvc-srcip-")
    role = prefix
    cidrs = ctx.ingress_cidrs()

    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "cloudformation.amazonaws.com"},
             "Action": "sts:AssumeRole"},
            {"Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
             "Action": "sts:AssumeRole"},
        ],
    })
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=trust,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="own-queues",
        PolicyDocument=_role_policy(partition, ctx.region, ctx.account, prefix, cidrs),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="own-queues"), "NoSuchEntity"))

    probe_name = f"{prefix}-probe"
    probe_url = sqs.create_queue(QueueName=probe_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=probe_url), _NO_QUEUE[0]))

    session = "srcip-direct"
    creds = _retry_denied(lambda: ctx.client("sts").assume_role(
        RoleArn=role_arn, RoleSessionName=session))["Credentials"]
    as_role = ctx.client("sqs", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    # Positive control: from the caller's address the role's allow is in force.
    attrs = _retry_denied(lambda: as_role.get_queue_attributes(
        QueueUrl=probe_url, AttributeNames=["QueueArn"]))["Attributes"]
    assert attrs["QueueArn"] == f"arn:{partition}:sqs:{ctx.region}:{ctx.account}:{probe_name}", (
        f"the role read QueueArn {attrs.get('QueueArn')!r} for its own probe queue"
    )

    direct_name = f"{prefix}-direct"

    def direct_create():
        return as_role.create_queue(QueueName=direct_name, tags={"sim2real": CHECK})

    def undo_direct(r):
        ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=r["QueueUrl"]), _NO_QUEUE[0]))

    _expect_identity_deny(direct_create, undo_direct)
    expect_error(lambda: sqs.get_queue_url(QueueName=direct_name), *_NO_QUEUE)

    # The same role, used by CloudFormation, creates a queue under the same deny.
    stack_queue = f"{prefix}-stack"
    stack_id = create_stack(ctx, cf, f"{prefix}-stack", _template(stack_queue), RoleARN=role_arn)
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack under the role ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Queue")["StackResourceDetail"]["PhysicalResourceId"]
    listed = until(
        lambda: [u for u in paginate(sqs, "list_queues", "QueueUrls", QueueNamePrefix=stack_queue)
                 if u.rsplit("/", 1)[1] == stack_queue],
        bool,
    )
    assert listed == [physical], f"ListQueues found {listed!r} for the stack's queue {physical!r}"
    vt = sqs.get_queue_attributes(QueueUrl=physical, AttributeNames=["VisibilityTimeout"])
    assert vt["Attributes"] == {"VisibilityTimeout": "40"}, (
        f"the stack's queue reads {vt['Attributes']!r}, expected VisibilityTimeout 40"
    )
    body = f"{prefix}-body"
    sqs.send_message(QueueUrl=physical, MessageBody=body)
    got = sqs.receive_message(QueueUrl=physical, WaitTimeSeconds=10).get("Messages", [])
    assert [m["Body"] for m in got] == [body], f"the stack's queue returned {got!r}"

    # The deny still holds for the role's own direct call after the stack succeeded.
    _expect_identity_deny(direct_create, undo_direct)
    expect_error(lambda: sqs.get_queue_url(QueueName=direct_name), *_NO_QUEUE)

    delete_stack(cf, stack_id)
    until_raises(lambda: sqs.get_queue_url(QueueName=stack_queue))
    expect_error(lambda: sqs.get_queue_url(QueueName=stack_queue), *_NO_QUEUE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
