"""deploy-topic-name-already-taken-rejected-and-the-owning-topic-survives-the-rollback."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-topic-name-already-taken-rejected-and-the-owning-topic-survives-the-rollback"
GROUP = "deploy"
SERVICES = ["cloudformation", "sns"]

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


_GONE = ("NotFound", "Topic does not exist")


def _template(topic_name, broken_name):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Topic": {"Type": "AWS::SNS::Topic", "Properties": {"TopicName": topic_name}},
            # A display name past 100 characters is refused by SNS once the named topic exists.
            "Broken": {"Type": "AWS::SNS::Topic", "DependsOn": "Topic", "Properties": {
                "TopicName": broken_name, "DisplayName": "d" * 101}},
        },
        "Outputs": {"TopicArn": {"Value": {"Ref": "Topic"}}},
    })


def _owner_template(topic_name):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Topic": {"Type": "AWS::SNS::Topic", "Properties": {"TopicName": topic_name}}},
        "Outputs": {"TopicArn": {"Value": {"Ref": "Topic"}}},
    })


def _topic_arn(ctx, partition, name):
    return f"arn:{partition}:sns:{ctx.region}:{ctx.account}:{name}"


def _listed(sns, arn):
    return [t["TopicArn"] for t in paginate(sns, "list_topics", "Topics") if t["TopicArn"] == arn]


def _tags(sns, arn):
    tags_ = sns.list_tags_for_resource(ResourceArn=arn)["Tags"]
    return {t["Key"]: t["Value"] for t in tags_}


def _deploy_failing(ctx, cf, topic_name, budget):
    """Create the two-topic stack with ``topic_name``; return (stack id, status, broken name)."""
    broken = ctx.unique_name("sim2real-xsvc-topic-bad-")
    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-topic-dup-"),
                            _template(topic_name, broken))
    return stack_id, wait_stack(cf, stack_id, timeout_s=budget), broken


def _assert_refused(ctx, cf, sns, taken, taken_arn, budget):
    """A second stack naming ``taken`` fails NAME_CONFLICT_VALIDATION and provisions nothing."""
    partition = taken_arn.split(":")[1]
    stack_id, status, broken = _deploy_failing(ctx, cf, taken, budget)
    assert status == "ROLLBACK_COMPLETE", f"conflicting stack ended {status!r}"
    rows = [(r[0], r[1], r[2], r[3], masked(r[4] or "", ctx.account, taken), r[5])
            for r in validation_rows(cf, stack_id)]
    reason = (f"Resource of type 'AWS::SNS::Topic' with identifier "
              f"'arn:{partition}:sns:{ctx.region}:<account>:<name>' already exists.")
    want = [("Topic", "NAME_CONFLICT_VALIDATION", "FAILED", "FAIL", reason, "/Resources/Topic")]
    assert rows == want, f"validation rows {rows!r}, expected {want!r}"
    touched = decisive_rows(stack_events(cf, stack_id), "Topic", "Broken")
    assert touched == [], f"a refused stack provisioned resources: {touched!r}"
    resources = cf.describe_stack_resources(StackName=stack_id)["StackResources"]
    assert resources == [], f"a refused stack lists resources: {resources!r}"
    expect_error(lambda: sns.get_topic_attributes(TopicArn=_topic_arn(ctx, partition, broken)),
                 *_GONE)
    got = sns.get_topic_attributes(TopicArn=taken_arn)["Attributes"]["TopicArn"]
    assert got == taken_arn, f"the taken topic reads {got!r} after the rollback"
    listed = _listed(sns, taken_arn)
    assert listed == [taken_arn], f"ListTopics shows {listed!r} for the taken topic"


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack naming a TopicName another stack or SNS already holds fails NAME_CONFLICT_VALIDATION.

    Nothing is provisioned and the holder's topic, tags and stack resource are intact; with a free
    name the same template creates the topic, fails on the bad one and rolls the topic back.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/validate-stack-deployments.html
    """
    cf = ctx.client("cloudformation")
    sns = ctx.client("sns")
    budget = max(300.0, (ctx.time_left() or 900.0) / 4)

    owner_stack = ctx.unique_name("sim2real-xsvc-topic-owner-")
    owned = ctx.unique_name("sim2real-xsvc-topic-own-")
    owner_id = create_stack(ctx, cf, owner_stack, _owner_template(owned))
    status = wait_stack(cf, owner_id, timeout_s=budget)
    assert status == "CREATE_COMPLETE", (
        f"owner stack ended {status!r}: {decisive_rows(stack_events(cf, owner_id))!r}")
    partition = owner_id.split(":")[1]
    owned_arn = stack_outputs(cf, owner_id)["TopicArn"]
    assert owned_arn == _topic_arn(ctx, partition, owned), f"owner Ref {owned_arn!r}"
    assert until(lambda: _listed(sns, owned_arn), bool) == [owned_arn], "owner topic not listed"
    owner_tags = _tags(sns, owned_arn)
    assert owner_tags.get("sim2real") == owner_stack, f"owner topic tags {owner_tags!r}"

    # Control: the same template with a free name creates the topic, then the bad topic fails.
    free = ctx.unique_name("sim2real-xsvc-topic-free-")
    control_id, status, broken = _deploy_failing(ctx, cf, free, budget)
    assert status == "ROLLBACK_COMPLETE", f"control stack ended {status!r}"
    assert validation_rows(cf, control_id) == [], "the control stack failed early validation"
    events = stack_events(cf, control_id)
    rows = decisive_rows(events, "Topic", "Broken")
    want = [("Topic", "CREATE_COMPLETE"), ("Broken", "CREATE_FAILED"),
            ("Broken", "DELETE_COMPLETE"), ("Topic", "DELETE_COMPLETE")]
    assert rows == want, f"control stack rows {rows!r}, expected {want!r}"
    got = handler_reason(failed_reason(events, "Broken"), ctx.account, broken)
    want_reason = ("Invalid parameter: Attributes Reason: DisplayName (Service: Sns, Status Code: "
                   "400, Request ID: <id>) (SDK Attempt Count: <n>)", "InvalidRequest")
    assert got == want_reason, f"bad topic reason {got!r}, expected {want_reason!r}"
    free_arn = _topic_arn(ctx, partition, free)
    until_raises(lambda: sns.get_topic_attributes(TopicArn=free_arn))
    expect_error(lambda: sns.get_topic_attributes(TopicArn=free_arn), *_GONE)

    _assert_refused(ctx, cf, sns, owned, owned_arn, budget)
    detail = cf.describe_stack_resource(StackName=owner_id, LogicalResourceId="Topic")[
        "StackResourceDetail"]
    held = (detail["ResourceStatus"], detail["PhysicalResourceId"])
    assert held == ("CREATE_COMPLETE", owned_arn), f"owner stack resource reads {held!r}"
    assert _tags(sns, owned_arn) == owner_tags, f"owner topic tags now {_tags(sns, owned_arn)!r}"

    direct = ctx.unique_name("sim2real-xsvc-topic-sdk-")
    direct_arn = sns.create_topic(
        Name=direct, Tags=[{"Key": "sim2real", "Value": direct}])["TopicArn"]
    ctx.on_cleanup(lambda: sns.delete_topic(TopicArn=direct_arn))
    assert direct_arn == _topic_arn(ctx, partition, direct), f"CreateTopic arn {direct_arn!r}"
    until(lambda: _listed(sns, direct_arn), bool)
    _assert_refused(ctx, cf, sns, direct, direct_arn, budget)
    direct_tags = _tags(sns, direct_arn)
    assert direct_tags == {"sim2real": direct}, f"SDK topic tags now {direct_tags!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
