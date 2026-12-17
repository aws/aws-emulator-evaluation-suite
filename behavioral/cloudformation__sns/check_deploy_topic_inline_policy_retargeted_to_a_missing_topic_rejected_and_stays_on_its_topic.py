"""deploy-topic-inline-policy-retargeted-to-a-missing-topic-rejected-and-stays-on-its-topic."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-topic-inline-policy-retargeted-to-a-missing-topic-rejected-and-stays-on-its-topic"
GROUP = "deploy"
SERVICES = ["cloudformation", "sns"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0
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
    """Call ``fn()`` every 2 s until it raises a ClientError, as a deleted topic eventually does.

    The caller grades that error with expect_error; ``fn`` still succeeding at the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still readable after {timeout_s:.0f}s: {result!r}")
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


# ---- Check-specific: the template, then run(). ----

_GRANT_SID = "AllowOwnAccountPublishOnly"
_DEFAULT_SID = "__default_statement_ID"
_TOPIC_GONE = ("NotFound", "Topic does not exist")
_REJECTED = (
    "Topic does not exist (Service: Sns, Status Code: 404, Request ID: <id>) (SDK Attempt Count: <n>)",
    "NotFound",
)


def _template(kept, spare, target_arn):
    """Two topics and one inline policy attached to ``target_arn`` (a Ref or a literal ARN)."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Kept": {"Type": "AWS::SNS::Topic", "Properties": {"TopicName": kept}},
            "Spare": {"Type": "AWS::SNS::Topic", "Properties": {"TopicName": spare}},
            "Grant": {"Type": "AWS::SNS::TopicInlinePolicy", "Properties": {
                "TopicArn": target_arn,
                "PolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Sid": _GRANT_SID, "Effect": "Allow",
                    "Principal": {"AWS": {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}},
                    "Action": "sns:Publish", "Resource": target_arn,
                }]},
            }},
        },
    })


def _sids(sns, arn):
    """Sorted statement ids of the topic's current access policy."""
    doc = json.loads(sns.get_topic_attributes(TopicArn=arn)["Attributes"]["Policy"])
    return sorted(s.get("Sid", "") for s in doc["Statement"])


def _physical_id(cf, stack_id, logical):
    return cf.describe_stack_resource(StackName=stack_id, LogicalResourceId=logical)[
        "StackResourceDetail"]["PhysicalResourceId"]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Retargeting an AWS::SNS::TopicInlinePolicy to a topic that does not exist fails the update and
    rolls back with the policy still on its topic; retargeting it to an existing topic then succeeds.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-sns-topicinlinepolicy.html
    """
    cf = ctx.client("cloudformation")
    sns = ctx.client("sns")
    stack = ctx.unique_name("sim2real-xsvc-inlmiss-")
    kept = ctx.unique_name("sim2real-xsvc-inlmiss-k-")
    spare = ctx.unique_name("sim2real-xsvc-inlmiss-s-")
    missing = ctx.unique_name("sim2real-xsvc-inlmiss-none-")

    stack_id = create_stack(ctx, cf, stack, _template(kept, spare, {"Ref": "Kept"}))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    partition = stack_id.split(":")[1]
    kept_arn = f"arn:{partition}:sns:{ctx.region}:{ctx.account}:{kept}"
    spare_arn = f"arn:{partition}:sns:{ctx.region}:{ctx.account}:{spare}"
    missing_arn = f"arn:{partition}:sns:{ctx.region}:{ctx.account}:{missing}"
    assert _sids(sns, kept_arn) == [_GRANT_SID], f"kept topic statements {_sids(sns, kept_arn)!r}"
    expect_error(lambda: sns.get_topic_attributes(TopicArn=missing_arn), *_TOPIC_GONE)

    # The one break: the replacement targets a topic ARN in this account that was never created.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(kept, spare, missing_arn))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"update to a missing topic ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    rows = validation_rows(cf, stack_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    reason = failed_reason(stack_events(cf, stack_id), "Grant", "UPDATE_FAILED")
    got = handler_reason(reason, ctx.account, missing, kept, spare)
    assert got == _REJECTED, f"handler reason {got!r}, expected {_REJECTED!r}"

    # Effect absent: no topic appeared and the policy still governs, and is held for, the kept topic.
    expect_error(lambda: sns.get_topic_attributes(TopicArn=missing_arn), *_TOPIC_GONE)
    held = _physical_id(cf, stack_id, "Grant")
    assert held == kept_arn, f"after rollback the physical id is {held!r}, expected {kept_arn!r}"
    reads = [_sids(sns, kept_arn) for _ in range(3)]
    assert reads == [[_GRANT_SID]] * 3, f"kept topic statements after rollback {reads!r}"

    # Restore: the same retarget to a topic that exists completes and moves the policy.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(kept, spare, {"Ref": "Spare"}))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"update to an existing topic ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    moved = _physical_id(cf, stack_id, "Grant")
    assert moved == spare_arn, f"after the valid retarget the physical id is {moved!r}"
    on_spare = until(lambda: _sids(sns, spare_arn), lambda s: s == [_GRANT_SID])
    assert on_spare == [_GRANT_SID], f"spare topic statements {on_spare!r}"
    on_kept = until(lambda: _sids(sns, kept_arn), lambda s: s == [_DEFAULT_SID])
    assert on_kept == [_DEFAULT_SID], f"kept topic statements after the move {on_kept!r}"

    # Deleting the stack removes both of its topics.
    delete_stack(cf, stack_id)
    for arn in (kept_arn, spare_arn):
        until_raises(lambda a=arn: sns.get_topic_attributes(TopicArn=a))
        expect_error(lambda a=arn: sns.get_topic_attributes(TopicArn=a), *_TOPIC_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
