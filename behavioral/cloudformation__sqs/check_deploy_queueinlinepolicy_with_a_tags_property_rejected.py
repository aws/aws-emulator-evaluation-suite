"""deploy-queueinlinepolicy-with-a-tags-property-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-queueinlinepolicy-with-a-tags-property-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "sqs"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget
def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; an undeclared ``key`` fails."""
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks every 2 s until a status in ``terminal``; every error propagates."""
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe twice."""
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
    """Poll ``fn()`` every 2 s until ``done(result)`` and return it; a late result fails."""
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by name; a never-accepted name is a no-op."""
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
    """CreateStack tagged with the run name; cleanup is registered before the call."""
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


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # ``describe_events`` is CloudFormation's DescribeEvents operation: its OperationEvents carry the
    # early-validation results, which DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``; a success is undone, then fails."""
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


_MISSING_QUEUE = ("AWS.SimpleQueueService.NonExistentQueue", "The specified queue does not exist.")


def _send_only_policy(account_root, queue_arn):
    return {
        "Version": "2012-10-17",
        "Statement": [{"Sid": "OwnAccountSends", "Effect": "Allow",
                       "Principal": {"AWS": account_root},
                       "Action": "sqs:SendMessage", "Resource": queue_arn}],
    }


def _queue_with_policy(queue_name, policy_tags):
    """A queue and a QueueInlinePolicy on it; ``policy_tags`` given puts a Tags property on the policy."""
    policy_props = {
        "Queue": {"Ref": "Box"},
        "PolicyDocument": _send_only_policy(
            {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"},
            {"Fn::GetAtt": ["Box", "Arn"]},
        ),
    }
    if policy_tags is not None:
        policy_props["Tags"] = policy_tags
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Box": {"Type": "AWS::SQS::Queue", "Properties": {"QueueName": queue_name}},
            "BoxPolicy": {"Type": "AWS::SQS::QueueInlinePolicy", "Properties": policy_props},
        },
    })


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AWS::SQS::QueueInlinePolicy takes no Tags: property validation refuses the stack before any
    resource starts, so no queue exists, while the same template untagged attaches the policy."""
    cf = ctx.client("cloudformation")
    sqs = ctx.client("sqs")
    good_queue = ctx.unique_name("sim2real-xsvc-qiptag-ok-")
    bad_queue = ctx.unique_name("sim2real-xsvc-qiptag-bad-")

    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-qiptag-okstack-"),
                           _queue_with_policy(good_queue, None))
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    partition = good_id.split(":")[1]
    good_url = sqs.get_queue_url(QueueName=good_queue)["QueueUrl"]
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(good_queue)}", good_url), (
        f"GetQueueUrl answered {good_url!r} for queue {good_queue!r}"
    )
    good_arn = f"arn:{partition}:sqs:{ctx.region}:{ctx.account}:{good_queue}"
    # Queue attributes can take a moment to show a change; poll until the policy reads back.
    read = until(lambda: sqs.get_queue_attributes(
        QueueUrl=good_url, AttributeNames=["Policy", "QueueArn"]).get("Attributes", {}),
        lambda a: "Policy" in a)
    assert read["QueueArn"] == good_arn, f"the URL addresses {read['QueueArn']!r}, not {good_arn!r}"
    attached = json.loads(read["Policy"])
    want = _send_only_policy(f"arn:{partition}:iam::{ctx.account}:root", good_arn)
    assert attached == want, f"control queue policy {attached!r}, expected {want!r}"

    bad_name = ctx.unique_name("sim2real-xsvc-qiptag-badstack-")
    bad_id = create_stack(ctx, cf, bad_name,
                          _queue_with_policy(bad_queue, [{"Key": "team", "Value": "inbox"}]))
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"stack with a tagged policy ended {status!r}"
    rows = validation_rows(cf, bad_id)
    want_rows = [("BoxPolicy", "PROPERTY_VALIDATION", "FAILED", "FAIL",
                  "Unsupported property [Tags]", "/Resources/BoxPolicy/Properties/Tags")]
    assert rows == want_rows, f"validation rows {rows!r}, expected {want_rows!r}"
    # The refusal comes before any resource is provisioned: neither logical id has an event.
    started = decisive_rows(stack_events(cf, bad_id), "Box", "BoxPolicy")
    assert started == [], f"resources of the refused stack reached {started!r}"
    listed = [u for u in paginate(sqs, "list_queues", "QueueUrls", QueueNamePrefix=bad_queue)
              if u.rsplit("/", 1)[1] == bad_queue]
    assert listed == [], f"the refused stack's queue is listed: {listed!r}"
    expect_error(lambda: sqs.get_queue_url(QueueName=bad_queue), *_MISSING_QUEUE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
