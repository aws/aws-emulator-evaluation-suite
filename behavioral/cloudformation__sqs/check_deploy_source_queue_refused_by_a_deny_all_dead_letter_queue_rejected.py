"""deploy-source-queue-refused-by-a-deny-all-dead-letter-queue-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-source-queue-refused-by-a-deny-all-dead-letter-queue-rejected"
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


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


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


def _rejected(partition, region):
    """SQS's refusal of a RedrivePolicy the target DLQ's RedriveAllowPolicy forbids."""
    return (
        "Value RedrivePolicy(maxReceiveCount=2, deadLetterTargetArn="
        f"arn:{partition}:sqs:{region}:<account>:<name>) for parameter RedrivePolicy is invalid. "
        "Reason: The value for the dead-letter queue's RedriveAllowPolicy attribute prevents you "
        "from completing this request. "
        "(Service: Sqs, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
        "GeneralServiceException",
    )


def _template(source, dlq, allow):
    """A DLQ with the given RedriveAllowPolicy and a source queue whose RedrivePolicy targets it."""
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": {
        "Dlq": {"Type": "AWS::SQS::Queue", "Properties": {
            "QueueName": dlq, "RedriveAllowPolicy": allow}},
        "Source": {"Type": "AWS::SQS::Queue", "Properties": {
            "QueueName": source,
            "RedrivePolicy": {"deadLetterTargetArn": {"Fn::GetAtt": ["Dlq", "Arn"]},
                              "maxReceiveCount": 2},
        }},
    }})


def _own_queue_urls(sqs, name):
    return [u for u in paginate(sqs, "list_queues", "QueueUrls", QueueNamePrefix=name,
                                MaxResults=1000) if u.rsplit("/", 1)[1] == name]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack source queue targeting a DLQ whose RedriveAllowPolicy is denyAll fails with SQS's
    refusal and rolls back; the same pair with byQueue naming that source deploys and is wired.
    """
    cf = ctx.client("cloudformation")
    sqs = ctx.client("sqs")
    names = {k: ctx.unique_name(f"sim2real-xsvc-rdallow-{k}-") for k in ("gs", "gd", "bs", "bd")}

    good_stack = ctx.unique_name("sim2real-xsvc-rdallow-good-")
    src_arn = {"Fn::Sub": "arn:${AWS::Partition}:sqs:${AWS::Region}:${AWS::AccountId}:" + names["gs"]}
    good_id = create_stack(ctx, cf, good_stack, _template(
        names["gs"], names["gd"], {"redrivePermission": "byQueue", "sourceQueueArns": [src_arn]}))
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}")
    partition = good_id.split(":")[1]
    arn = f"arn:{partition}:sqs:{ctx.region}:{ctx.account}:"
    src_url = sqs.get_queue_url(QueueName=names["gs"])["QueueUrl"]
    dlq_url = sqs.get_queue_url(QueueName=names["gd"])["QueueUrl"]
    allow = json.loads(sqs.get_queue_attributes(
        QueueUrl=dlq_url, AttributeNames=["RedriveAllowPolicy"])["Attributes"]["RedriveAllowPolicy"])
    assert allow == {"redrivePermission": "byQueue", "sourceQueueArns": [arn + names["gs"]]}, (
        f"the control DLQ's RedriveAllowPolicy reads {allow!r}")
    redrive = json.loads(sqs.get_queue_attributes(
        QueueUrl=src_url, AttributeNames=["RedrivePolicy"])["Attributes"]["RedrivePolicy"])
    assert redrive == {"deadLetterTargetArn": arn + names["gd"], "maxReceiveCount": 2}, (
        f"the control source's RedrivePolicy reads {redrive!r}")
    sources = until(lambda: paginate(sqs, "list_dead_letter_source_queues", "queueUrls",
                                     QueueUrl=dlq_url), lambda u: src_url in u)
    assert sources == [src_url], f"the control DLQ lists sources {sources!r}"

    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-rdallow-bad-"), _template(
        names["bs"], names["bd"], {"redrivePermission": "denyAll"}))
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"the stack wiring a denyAll DLQ ended {status!r}"
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    reason = failed_reason(stack_events(cf, bad_id), "Source")
    got = handler_reason(reason, ctx.account, names["bs"], names["bd"])
    want = _rejected(partition, ctx.region)
    assert got == want, f"handler reason {got!r}, expected {want!r}"
    order = decisive_rows(stack_events(cf, bad_id), "Dlq")
    assert ("Dlq", "CREATE_COMPLETE") in order and order[-1] == ("Dlq", "DELETE_COMPLETE"), (
        f"the denyAll DLQ must be created then rolled back; its rows were {order!r}")

    # Rolled back: neither queue of the refused pair remains.
    for key in ("bs", "bd"):
        until(lambda k=key: _own_queue_urls(sqs, names[k]), lambda u: u == [])
        expect_error(lambda k=key: sqs.get_queue_url(QueueName=names[k]), *_GONE)

    delete_stack(cf, good_id)
    until_raises(lambda: sqs.get_queue_url(QueueName=names["gs"]))
    expect_error(lambda: sqs.get_queue_url(QueueName=names["gs"]), *_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
