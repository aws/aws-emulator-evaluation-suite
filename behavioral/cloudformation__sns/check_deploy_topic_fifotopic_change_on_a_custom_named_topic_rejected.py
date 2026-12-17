"""deploy-topic-fifotopic-change-on-a-custom-named-topic-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-topic-fifotopic-change-on-a-custom-named-topic-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "sns"]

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

_GONE = ("NotFound", "Topic does not exist")
_TAKEN = ("Topic creation failed because the topic already exists", "AlreadyExists")


def _template(topic_name, fifo):
    """One topic with a custom TopicName, which CloudFormation will not replace in place."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Ledger": {"Type": "AWS::SNS::Topic", "Properties": {
            "TopicName": topic_name, "FifoTopic": fifo}}},
        "Outputs": {"LedgerRef": {"Value": {"Ref": "Ledger"}}},
    })


def _listed_arns(sns):
    return {t["TopicArn"] for t in paginate(sns, "list_topics", "Topics")}


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Flipping FifoTopic on a custom-named topic replaces it under the same name, which the topic
    handler refuses as AlreadyExists; the stack rolls back to the same standard topic, and the
    flip with a new .fifo name then replaces it.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-sns-topic.html
    """
    cf = ctx.client("cloudformation")
    sns = ctx.client("sns")
    stack = ctx.unique_name("sim2real-xsvc-fifonamed-")
    name = ctx.unique_name("sim2real-xsvc-fifonamed-t-")

    stack_id = create_stack(ctx, cf, stack, _template(name, False))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    partition = stack_id.split(":")[1]
    arn = f"arn:{partition}:sns:{ctx.region}:{ctx.account}:{name}"
    ref = stack_outputs(cf, stack_id)["LedgerRef"]
    assert ref == arn, f"Ref is {ref!r}, expected the custom-named topic's ARN"
    until(lambda: _listed_arns(sns), lambda arns: arn in arns)

    # Break one thing: FifoTopic flips while the custom name stays.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(name, True))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"the refused update ended {status!r}"
    events = stack_events(cf, stack_id)
    rows = decisive_rows(events, "Ledger")
    assert rows[:2] == [("Ledger", "CREATE_COMPLETE"), ("Ledger", "UPDATE_FAILED")], (
        f"the topic's decisive events are {rows!r}"
    )
    # The replacement is attempted under the same name, and the topic handler refuses it.
    got = handler_reason(failed_reason(events, "Ledger", "UPDATE_FAILED"), ctx.account, name)
    assert got == _TAKEN, f"the topic's UPDATE_FAILED handler reason is {got!r}, expected {_TAKEN!r}"

    # The effect is absent: the same topic answers, still standard, and no replacement exists.
    assert stack_outputs(cf, stack_id)["LedgerRef"] == arn, "Ref moved after a rolled-back update"
    kept = sns.get_topic_attributes(TopicArn=arn)["Attributes"]
    assert (kept.get("TopicArn"), kept.get("FifoTopic")) == (arn, None), (
        f"the kept topic reads TopicArn={kept.get('TopicArn')!r} FifoTopic={kept.get('FifoTopic')!r}"
    )
    sent = sns.publish(TopicArn=arn, Message="still standard")
    assert sent.get("MessageId") and "SequenceNumber" not in sent, f"standard publish answered {sent!r}"

    # Restore: the same flip with a new name ending in .fifo replaces the topic.
    fifo_name = f"{name}-v2.fifo"
    fifo_arn = f"arn:{partition}:sns:{ctx.region}:{ctx.account}:{fifo_name}"
    cf.update_stack(StackName=stack_id, TemplateBody=_template(fifo_name, True))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"the renamed flip ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    assert stack_outputs(cf, stack_id)["LedgerRef"] == fifo_arn, "Ref does not name the .fifo replacement"
    listed = until(lambda: _listed_arns(sns), lambda arns: fifo_arn in arns and arn not in arns)
    assert fifo_arn in listed and arn not in listed, "ListTopics never settled on the replacement"
    fifo_attrs = sns.get_topic_attributes(TopicArn=fifo_arn)["Attributes"]
    assert fifo_attrs.get("FifoTopic") == "true", f"the replacement reads FifoTopic={fifo_attrs.get('FifoTopic')!r}"
    until_raises(lambda: sns.get_topic_attributes(TopicArn=arn))
    expect_error(lambda: sns.get_topic_attributes(TopicArn=arn), *_GONE)

    delete_stack(cf, stack_id)
    until_raises(lambda: sns.get_topic_attributes(TopicArn=fifo_arn))
    expect_error(lambda: sns.get_topic_attributes(TopicArn=fifo_arn), *_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
