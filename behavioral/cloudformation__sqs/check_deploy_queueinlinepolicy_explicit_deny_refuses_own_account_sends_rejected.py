"""deploy-queueinlinepolicy-explicit-deny-refuses-own-account-sends-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-queueinlinepolicy-explicit-deny-refuses-own-account-sends-rejected"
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


# ---- Check-specific ----

_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "The specified queue does not exist.")
# A Deny added to a queue's policy can take a couple of minutes to be enforced.
_ENFORCE_S = 240.0


def _template(guarded, open_, with_deny):
    resources = {
        "Guarded": {"Type": "AWS::SQS::Queue", "Properties": {"QueueName": guarded}},
        "Open": {"Type": "AWS::SQS::Queue", "Properties": {"QueueName": open_}},
    }
    if with_deny:
        resources["SendBlock"] = {"Type": "AWS::SQS::QueueInlinePolicy", "Properties": {
            "Queue": {"Fn::GetAtt": ["Guarded", "QueueUrl"]},
            "PolicyDocument": {
                "Version": "2012-10-17",
                "Statement": [{
                    "Sid": "RefuseOwnAccountSends",
                    "Effect": "Deny",
                    "Principal": {"AWS": {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}},
                    "Action": "sqs:SendMessage",
                    "Resource": {"Fn::GetAtt": ["Guarded", "Arn"]},
                }],
            },
        }}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": {
            "GuardedUrl": {"Value": {"Ref": "Guarded"}},
            "GuardedArn": {"Value": {"Fn::GetAtt": ["Guarded", "Arn"]}},
            "OpenUrl": {"Value": {"Ref": "Open"}},
        },
    })


def _first_refusal(sqs, url, prefix):
    """Send numbered bodies until one is refused; return (accepted bodies, refused body, error)."""
    accepted = []
    deadline = time.monotonic() + _ENFORCE_S
    n = 0
    while True:
        body = f"{prefix}-{n}"
        try:
            sqs.send_message(QueueUrl=url, MessageBody=body)
        except ClientError as exc:
            err = exc.response["Error"]
            return accepted, body, (err.get("Code"), err.get("Message"))
        accepted.append(body)
        if time.monotonic() > deadline:
            raise AssertionError(f"sends were still accepted after {_ENFORCE_S:.0f}s: {accepted!r}")
        n += 1
        time.sleep(min(2.0 * 1.5 ** n, 20.0))


def _send_until_accepted(sqs, url, body, timeout_s=120.0):
    """SendMessage until accepted (a removed Deny stops applying shortly); refusals past it raise."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return sqs.send_message(QueueUrl=url, MessageBody=body)["MessageId"]
        except ClientError as exc:
            if exc.response["Error"].get("Code") != "AccessDenied" or time.monotonic() > deadline:
                raise
        time.sleep(2)


def _drain(sqs, url, want_count, timeout_s=60.0):
    """Receive and delete until ``want_count`` bodies were read or the budget ends; return them."""
    bodies = []
    deadline = time.monotonic() + timeout_s
    while len(bodies) < want_count and time.monotonic() < deadline:
        for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                     WaitTimeSeconds=2).get("Messages", []):
            bodies.append(m["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return bodies


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes",
      "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A stack's QueueInlinePolicy denying sqs:SendMessage to its own account refuses the owner's
    sends to that queue with AccessDenied, while its sibling queue accepts; the update dropping the
    policy removes it and the same send is then delivered.
    """
    cf = ctx.client("cloudformation")
    sqs = ctx.client("sqs")
    guarded = ctx.unique_name("sim2real-xsvc-inldeny-g-")
    open_ = ctx.unique_name("sim2real-xsvc-inldeny-o-")
    caller_arn = ctx.client("sts").get_caller_identity()["Arn"]

    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-inldeny-"),
                            _template(guarded, open_, with_deny=True))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}")
    out = stack_outputs(cf, stack_id)
    guarded_url = sqs.get_queue_url(QueueName=guarded)["QueueUrl"]
    open_url = sqs.get_queue_url(QueueName=open_)["QueueUrl"]
    assert (out["GuardedUrl"], out["OpenUrl"]) == (guarded_url, open_url), (
        f"stack Refs {out['GuardedUrl']!r}, {out['OpenUrl']!r} differ from GetQueueUrl")

    attrs = sqs.get_queue_attributes(QueueUrl=guarded_url,
                                     AttributeNames=["Policy", "QueueArn"])["Attributes"]
    statements = json.loads(attrs.get("Policy", "{}")).get("Statement", [])
    assert [(s.get("Sid"), s.get("Effect"), s.get("Action")) for s in statements] == [
        ("RefuseOwnAccountSends", "Deny", "sqs:SendMessage")], (
        f"the guarded queue's policy statements read {statements!r}")
    assert attrs["QueueArn"] == out["GuardedArn"], (
        f"QueueArn {attrs['QueueArn']!r} != GetAtt Arn {out['GuardedArn']!r}")

    # Control: the sibling queue in the same stack accepts and delivers.
    sqs.send_message(QueueUrl=open_url, MessageBody="sibling-accepted")
    got = _drain(sqs, open_url, 1)
    assert got == ["sibling-accepted"], f"the sibling queue delivered {got!r}"

    accepted, refused, err = _first_refusal(sqs, guarded_url, "probe")
    want = ("AccessDenied",
            f"User: {caller_arn} is not authorized to perform: sqs:sendmessage on resource: "
            f"{attrs['QueueArn']} with an explicit deny in a resource-based policy")
    assert err == want, f"the denied send answered {err!r}, expected {want!r}"
    # Absent: the refused body never reaches the queue; only sends accepted before enforcement do.
    held = _drain(sqs, guarded_url, len(accepted) + 1, timeout_s=max(10.0, 3.0 * len(accepted) + 10))
    assert refused not in held, f"the refused body {refused!r} was delivered: {held!r}"
    # Delivery is at least once, so a body may arrive twice: compare the distinct bodies.
    assert set(held) == set(accepted), (
        f"the guarded queue held {held!r}; sends accepted before enforcement were {accepted!r}")

    # Restore: dropping the inline policy removes it from the queue and the same send is delivered.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(guarded, open_, with_deny=False))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"policy-removing update ended {status!r}"
    after = until(lambda: sqs.get_queue_attributes(
        QueueUrl=guarded_url, AttributeNames=["Policy"]).get("Attributes", {}),
        lambda a: "Policy" not in a)
    assert after == {}, f"after dropping the QueueInlinePolicy the queue reads {after!r}"
    _send_until_accepted(sqs, guarded_url, refused)
    delivered = _drain(sqs, guarded_url, 1)
    assert delivered == [refused], f"after the policy was removed the queue delivered {delivered!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: sqs.get_queue_url(QueueName=guarded))
    expect_error(lambda: sqs.get_queue_url(QueueName=guarded), *_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
