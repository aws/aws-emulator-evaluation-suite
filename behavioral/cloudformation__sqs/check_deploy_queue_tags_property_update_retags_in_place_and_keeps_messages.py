"""deploy-queue-tags-property-update-retags-in-place-and-keeps-messages."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-queue-tags-property-update-retags-in-place-and-keeps-messages"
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


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError; a late success fails."""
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


def is_subsequence(want, rows):
    """True when ``want`` occurs in ``rows`` in order (gaps allowed)."""
    it = iter(rows)
    return all(w in it for w in want)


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


def _ledger_template(queue_name, labels):
    """One queue whose Tags property carries ``labels`` (a dict) in a fixed key order."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Ledger": {"Type": "AWS::SQS::Queue", "Properties": {
            "QueueName": queue_name,
            "VisibilityTimeout": 120,
            "Tags": [{"Key": k, "Value": v} for k, v in sorted(labels.items())],
        }}},
        "Outputs": {"LedgerUrl": {"Value": {"Ref": "Ledger"}}},
    })


def _receive_body(sqs, url, body, timeout_s):
    """Long-poll ``url`` until a message whose body is ``body`` arrives; return it."""
    deadline = time.monotonic() + timeout_s
    while True:
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5).get("Messages", [])
        match = [m for m in got if m["Body"] == body]
        if match:
            return match[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"no message with body {body!r} within {timeout_s:.0f}s")


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation",
      "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """Changing an AWS::SQS::Queue's Tags property updates the same queue in place: a changed
    value, a dropped key and an added key read back through SQS, and a message sent before stays."""
    cf = ctx.client("cloudformation")
    sqs = ctx.client("sqs")
    stack = ctx.unique_name("sim2real-xsvc-qtagupd-")
    queue = ctx.unique_name("sim2real-xsvc-qtagupd-q-")
    before = {"stage": "blue", "tier": "one"}
    after = {"stage": "green", "steward": "ops"}

    stack_id = create_stack(ctx, cf, stack, _ledger_template(queue, before))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    url = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"][0]["OutputValue"]
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(queue)}", url), (
        f"Ref of the queue is {url!r}, not a URL of queue {queue!r}"
    )
    listed = until(
        lambda: [u for u in paginate(sqs, "list_queues", "QueueUrls", QueueNamePrefix=queue)
                 if u.rsplit("/", 1)[1] == queue],
        bool)
    assert listed == [url], f"ListQueues found {listed!r} for Ref {url!r}"
    want_before = {**before, "sim2real": stack}
    first = until(lambda: sqs.list_queue_tags(QueueUrl=url).get("Tags", {}),
                  lambda t: t == want_before)
    assert first == want_before, f"tags after create {first!r}, expected {want_before!r}"
    attrs = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["CreatedTimestamp", "QueueArn"])["Attributes"]
    arn = f"arn:{stack_id.split(':')[1]}:sqs:{ctx.region}:{ctx.account}:{queue}"
    assert attrs["QueueArn"] == arn, f"the URL addresses {attrs['QueueArn']!r}, not {arn!r}"
    created = attrs["CreatedTimestamp"]

    body = f"kept-across-retag-{queue}"
    sent = sqs.send_message(QueueUrl=url, MessageBody=body)["MessageId"]

    cf.update_stack(StackName=stack_id, TemplateBody=_ledger_template(queue, after),
                    Tags=[{"Key": "sim2real", "Value": stack}])
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"tag update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    rows = decisive_rows(stack_events(cf, stack_id), "Ledger")
    assert is_subsequence([("Ledger", "CREATE_COMPLETE"), ("Ledger", "UPDATE_COMPLETE")], rows), (
        f"queue resource rows {rows!r}"
    )
    assert ("Ledger", "DELETE_COMPLETE") not in rows, f"the queue was replaced: {rows!r}"
    want_after = {**after, "sim2real": stack}
    second = until(lambda: sqs.list_queue_tags(QueueUrl=url).get("Tags", {}),
                   lambda t: t == want_after)
    assert second == want_after, f"tags after update {second!r}, expected {want_after!r}"
    same = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["CreatedTimestamp"])["Attributes"]["CreatedTimestamp"]
    assert same == created, f"CreatedTimestamp moved from {created!r} to {same!r}"

    # The message sent before the retag is still in the very same queue.
    got = _receive_body(sqs, url, body, 60.0)
    assert got["MessageId"] == sent, f"received {got['MessageId']!r}, sent {sent!r}"
    sqs.delete_message(QueueUrl=url, ReceiptHandle=got["ReceiptHandle"])

    delete_stack(cf, stack_id)
    until_raises(lambda: sqs.get_queue_url(QueueName=queue))
    expect_error(lambda: sqs.get_queue_url(QueueName=queue), *_MISSING_QUEUE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
