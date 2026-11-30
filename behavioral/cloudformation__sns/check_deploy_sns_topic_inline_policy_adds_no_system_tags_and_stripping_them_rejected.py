"""deploy-sns-topic-inline-policy-adds-no-system-tags-and-stripping-them-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-sns-topic-inline-policy-adds-no-system-tags-and-stripping-them-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "sns"]

_MARK = [{"Key": "sim2real", "Value": CHECK}]
_SYSTEM_KEYS = ("aws:cloudformation:stack-name", "aws:cloudformation:stack-id",
                "aws:cloudformation:logical-id")
_DONE = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}


def _statement(sid: str, resource) -> dict:
    return {"Version": "2012-10-17", "Statement": [{
        "Sid": sid, "Effect": "Allow",
        "Principal": {"AWS": {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}},
        "Action": "sns:GetTopicAttributes", "Resource": resource,
    }]}


def _settle(cfn, stack: str, budget_s: float = 240.0) -> str:
    """The stack's status once DescribeStacks reports a terminal one."""
    deadline = time.monotonic() + budget_s
    status = None
    while time.monotonic() < deadline:
        status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        if status in _DONE:
            return status
        time.sleep(2)
    raise AssertionError(f"stack never reached a terminal status in {budget_s}s; last {status!r}")


def _drop_stack(cfn, stack: str) -> None:
    """Delete the stack and block until CloudFormation reports it deleted."""
    cfn.delete_stack(StackName=stack)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _drop_topic(sns, arn: str) -> None:
    """Delete a topic the check created directly; DeleteTopic on a missing topic is a no-op."""
    sns.delete_topic(TopicArn=arn)


def _tag_map(sns, arn: str) -> dict:
    return {t["Key"]: t["Value"] for t in sns.list_tags_for_resource(ResourceArn=arn)["Tags"]}


def _until_tagged(sns, arn: str, keys, budget_s: float = 60.0) -> dict:
    """The topic's tags once every key in ``keys`` is among them."""
    deadline = time.monotonic() + budget_s
    seen: dict = {}
    while time.monotonic() < deadline:
        seen = _tag_map(sns, arn)
        if all(k in seen for k in keys):
            return seen
        time.sleep(2)
    raise AssertionError(f"tags {sorted(keys)!r} never all appeared in {budget_s}s; saw {seen!r}")


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _gone_soon(call, budget_s: float = 60.0):
    """(code, message) of the first refusal ``call`` meets; SNS reads may serve a deleted topic briefly."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            answer = call()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
        if time.monotonic() > deadline:
            raise AssertionError(f"still answered {budget_s}s after the delete: {answer!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An AWS::SNS::TopicInlinePolicy adds no aws:cloudformation:* tags to the topic it attaches to,
    while the stack's own topic gets them, and UntagResource of each of those system tags is refused.
    """
    cfn = ctx.client("cloudformation")
    sns = ctx.client("sns")

    outside_arn = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-tipol-outside-"),
                                   Tags=_MARK)["TopicArn"]
    ctx.on_cleanup(lambda: _drop_topic(sns, outside_arn))

    owned_name = ctx.unique_name("sim2real-xsvc-tipol-owned-")
    template = json.dumps({"Resources": {
        "Owned": {"Type": "AWS::SNS::Topic", "Properties": {"TopicName": owned_name}},
        "OwnedInline": {"Type": "AWS::SNS::TopicInlinePolicy", "Properties": {
            "TopicArn": {"Ref": "Owned"}, "PolicyDocument": _statement("OwnedRead", {"Ref": "Owned"})}},
        "OutsideInline": {"Type": "AWS::SNS::TopicInlinePolicy", "Properties": {
            "TopicArn": outside_arn, "PolicyDocument": _statement("OutsideRead", outside_arn)}},
    }})
    stack = ctx.unique_name("sim2real-xsvc-tipol-stack-")
    stack_id = cfn.create_stack(StackName=stack, TemplateBody=template, Tags=_MARK)["StackId"]
    ctx.on_cleanup(lambda: _drop_stack(cfn, stack))
    status = _settle(cfn, stack)
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}, expected CREATE_COMPLETE"

    partition = outside_arn.split(":")[1]
    owned_arn = f"arn:{partition}:sns:{ctx.region}:{ctx.account}:{owned_name}"
    physical = cfn.describe_stack_resource(
        StackName=stack, LogicalResourceId="OutsideInline")["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == outside_arn, f"the inline policy's physical id is {physical!r}, expected its topic ARN"
    outside_policy = json.loads(sns.get_topic_attributes(TopicArn=outside_arn)["Attributes"]["Policy"])
    sids = [st.get("Sid") for st in outside_policy["Statement"]]
    assert sids == ["OutsideRead"], f"the outside topic's policy statements are {sids!r}"

    # Control: the stack's own topic carries the three system tags.
    owned_tags = _until_tagged(sns, owned_arn, _SYSTEM_KEYS)
    want_system = {"aws:cloudformation:stack-name": stack, "aws:cloudformation:stack-id": stack_id,
                   "aws:cloudformation:logical-id": "Owned"}
    assert {k: owned_tags.get(k) for k in _SYSTEM_KEYS} == want_system, (
        f"the stack's topic tags are {owned_tags!r}; expected {want_system!r} among them"
    )

    # The topic behind the inline policy keeps exactly its own tag, read after the control converged.
    outside_tags = _tag_map(sns, outside_arn)
    assert outside_tags == {"sim2real": CHECK}, (
        f"the inline policy's topic must carry only its own tag, it reads {outside_tags!r}"
    )

    # A caller may remove its own tag from the stack's topic, but not a system tag.
    sns.tag_resource(ResourceArn=owned_arn, Tags=[{"Key": "sim2real-probe", "Value": "removable"}])
    sns.untag_resource(ResourceArn=owned_arn, TagKeys=["sim2real-probe"])
    after_control = _tag_map(sns, owned_arn)
    assert "sim2real-probe" not in after_control, f"the caller's own tag survived its removal: {after_control!r}"
    want = ("InvalidParameter",
            "Invalid parameter: Tags Reason: Caller is an end user and not allowed to mutate system tags")
    for key in _SYSTEM_KEYS:
        got = _refusal(lambda k=key: sns.untag_resource(ResourceArn=owned_arn, TagKeys=[k]))
        assert got == want, f"UntagResource of system tag {key!r}: expected {want!r}, got {got!r}"
    kept = _tag_map(sns, owned_arn)
    assert {k: kept.get(k) for k in _SYSTEM_KEYS} == want_system, (
        f"the refused removals must leave every system tag in place, tags read {kept!r}"
    )

    _drop_stack(cfn, stack)
    got = _gone_soon(lambda: sns.get_topic_attributes(TopicArn=owned_arn))
    assert got == ("NotFound", "Topic does not exist"), (
        f"the stack's topic after its delete: GetTopicAttributes answered {got!r}"
    )
    outside_tags = _tag_map(sns, outside_arn)
    assert outside_tags == {"sim2real": CHECK}, f"the outside topic's tags after the delete: {outside_tags!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
