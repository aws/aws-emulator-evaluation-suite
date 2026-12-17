"""deploy-topic-fifotopic-change-replaces-the-topic-with-a-fifo-one."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-topic-fifotopic-change-replaces-the-topic-with-a-fifo-one"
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

_GONE = ("NotFound", "Topic does not exist")
_NO_GROUP = ("InvalidParameter",
             "Invalid parameter: The MessageGroupId parameter is required for FIFO topics")
_LABEL = {"Key": "sim2real-kind", "Value": "ordered-feed"}


def _template(fifo):
    """One topic without a TopicName, so CloudFormation names it and may replace it."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Feed": {"Type": "AWS::SNS::Topic", "Properties": {
            "FifoTopic": fifo, "Tags": [_LABEL]}}},
        "Outputs": {
            "FeedRef": {"Value": {"Ref": "Feed"}},
            "FeedName": {"Value": {"Fn::GetAtt": ["Feed", "TopicName"]}},
        },
    })


def _listed_arns(sns):
    return {t["TopicArn"] for t in paginate(sns, "list_topics", "Topics")}


def _user_tags(sns, arn):
    """The topic's tags outside the aws: namespace, as a dict."""
    rows = sns.list_tags_for_resource(ResourceArn=arn)["Tags"]
    return {t["Key"]: t["Value"] for t in rows if not t["Key"].startswith("aws:")}


def _change_set(cf, name, change_set_id, timeout_s=120.0):
    """DescribeChangeSet once it leaves CREATE_PENDING/CREATE_IN_PROGRESS."""
    deadline = time.monotonic() + timeout_s
    while True:
        described = cf.describe_change_set(StackName=name, ChangeSetName=change_set_id)
        if described["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return described
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {described['Status']!r} after {timeout_s:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:deploy", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """Flipping FifoTopic to true on a stack's topic replaces it: the change set marks the property
    as requiring recreation, a new .fifo topic serves FIFO publishes, and the standard one is deleted.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-sns-topic.html
    """
    cf = ctx.client("cloudformation")
    sns = ctx.client("sns")
    stack = ctx.unique_name("sim2real-xsvc-fifoflip-")

    stack_id = create_stack(ctx, cf, stack, _template(False))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    partition = stack_id.split(":")[1]
    before = stack_outputs(cf, stack_id)
    old_arn = before["FeedRef"]
    assert old_arn == f"arn:{partition}:sns:{ctx.region}:{ctx.account}:{before['FeedName']}", (
        f"Ref is not the topic ARN of GetAtt TopicName: {before!r}"
    )
    assert not before["FeedName"].endswith(".fifo"), f"a standard topic got a FIFO name: {before!r}"
    until(lambda: _listed_arns(sns), lambda arns: old_arn in arns)
    # A standard topic takes a publish with no message group.
    sent = sns.publish(TopicArn=old_arn, Message="standard")
    assert sent.get("MessageId") and "SequenceNumber" not in sent, f"standard publish answered {sent!r}"

    created = cf.create_change_set(StackName=stack_id, ChangeSetName="sim2real-fifo-flip",
                                   ChangeSetType="UPDATE", TemplateBody=_template(True))
    described = _change_set(cf, stack_id, created["Id"])
    assert described["Status"] == "CREATE_COMPLETE", f"change set ended {described['Status']!r}: {described.get('StatusReason')!r}"
    changes = [(c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"],
                c["ResourceChange"].get("Replacement")) for c in described["Changes"]]
    assert changes == [("Feed", "Modify", "True")], f"change set changes are {changes!r}"
    targets = sorted((d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
                     for d in described["Changes"][0]["ResourceChange"]["Details"]
                     if d["Target"]["Attribute"] == "Properties")
    assert targets == [("FifoTopic", "Always")], f"property targets of the change are {targets!r}"

    cf.execute_change_set(StackName=stack_id, ChangeSetName=created["Id"])
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    after = stack_outputs(cf, stack_id)
    new_arn = after["FeedRef"]
    assert new_arn != old_arn, f"Ref still names the original topic after a FifoTopic change: {new_arn!r}"
    assert new_arn == f"arn:{partition}:sns:{ctx.region}:{ctx.account}:{after['FeedName']}", (
        f"Ref is not the topic ARN of GetAtt TopicName: {after!r}"
    )
    assert after["FeedName"].endswith(".fifo"), f"the replacement's generated name {after['FeedName']!r}"

    listed = until(lambda: _listed_arns(sns), lambda arns: new_arn in arns and old_arn not in arns)
    assert new_arn in listed and old_arn not in listed, "ListTopics never settled on the replacement"
    attrs = sns.get_topic_attributes(TopicArn=new_arn)["Attributes"]
    assert (attrs.get("TopicArn"), attrs.get("FifoTopic")) == (new_arn, "true"), (
        f"the replacement reads TopicArn={attrs.get('TopicArn')!r} FifoTopic={attrs.get('FifoTopic')!r}"
    )
    tags_now = until(lambda: _user_tags(sns, new_arn), lambda t: len(t) >= 2)
    assert tags_now == {"sim2real": stack, _LABEL["Key"]: _LABEL["Value"]}, (
        f"the replacement's own tags are {tags_now!r}"
    )

    # The replacement behaves as FIFO: a message group is required, and a grouped publish is sequenced.
    expect_error(lambda: sns.publish(TopicArn=new_arn, Message="ungrouped"), *_NO_GROUP)
    grouped = sns.publish(TopicArn=new_arn, Message="grouped", MessageGroupId="g1",
                          MessageDeduplicationId="d1")
    assert grouped.get("MessageId") and grouped.get("SequenceNumber"), f"FIFO publish answered {grouped!r}"

    until_raises(lambda: sns.get_topic_attributes(TopicArn=old_arn))
    expect_error(lambda: sns.get_topic_attributes(TopicArn=old_arn), *_GONE)

    delete_stack(cf, stack_id)
    until_raises(lambda: sns.get_topic_attributes(TopicArn=new_arn))
    expect_error(lambda: sns.get_topic_attributes(TopicArn=new_arn), *_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
