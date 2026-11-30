"""deploy-sns-topic-policy-on-an-outside-topic-adds-no-stack-or-system-tags."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-sns-topic-policy-on-an-outside-topic-adds-no-stack-or-system-tags"
GROUP = "deploy"
SERVICES = ["cloudformation", "sns"]

_OWN_TAG = {"sim2real": CHECK}
_STACK_TAGS = [{"Key": "sim2real", "Value": CHECK}, {"Key": "sim2real-layer", "Value": "stack"}]
_SID = "PublishFromOwnAccount"
_SYSTEM_KEYS = ("aws:cloudformation:stack-name", "aws:cloudformation:stack-id",
                "aws:cloudformation:logical-id")
_DONE = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}


def _document(resource) -> dict:
    """A policy letting this account publish to ``resource``; SNS takes one topic per statement."""
    return {"Version": "2012-10-17", "Statement": [{
        "Sid": _SID, "Effect": "Allow",
        "Principal": {"AWS": {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}},
        "Action": "sns:Publish", "Resource": resource,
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


def _failures(cfn, stack: str) -> list:
    """(logical id, status) of each failed resource event, to name what broke a create."""
    events = cfn.describe_stack_events(StackName=stack)["StackEvents"]
    return [(e.get("LogicalResourceId"), e.get("ResourceStatus"), e.get("ResourceStatusReason"))
            for e in events if e.get("ResourceStatus", "").endswith("FAILED")]


def _tag_map(sns, arn: str) -> dict:
    return {t["Key"]: t["Value"] for t in sns.list_tags_for_resource(ResourceArn=arn)["Tags"]}


def _tags_once_present(sns, arn: str, keys, budget_s: float = 60.0) -> dict:
    """The topic's tags once every key in ``keys`` is among them."""
    deadline = time.monotonic() + budget_s
    seen: dict = {}
    while time.monotonic() < deadline:
        seen = _tag_map(sns, arn)
        if all(k in seen for k in keys):
            return seen
        time.sleep(2)
    raise AssertionError(f"tags {sorted(keys)!r} never all appeared in {budget_s}s; saw {seen!r}")


def _sids(sns, arn: str) -> list:
    policy = json.loads(sns.get_topic_attributes(TopicArn=arn)["Attributes"]["Policy"])
    return [st.get("Sid") for st in policy["Statement"]]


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


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An AWS::SNS::TopicPolicy carries no tags of its own: the topic outside the stack it governs
    gains neither the stack's tags nor the aws:cloudformation:* system tags, which the stack's own topic gets.
    """
    cfn = ctx.client("cloudformation")
    sns = ctx.client("sns")

    outside_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-tpol-outside-"),
        Tags=[{"Key": k, "Value": v} for k, v in _OWN_TAG.items()],
    )["TopicArn"]
    ctx.on_cleanup(lambda: _drop_topic(sns, outside_arn))

    owned_name = ctx.unique_name("sim2real-xsvc-tpol-owned-")
    template = json.dumps({
        "Resources": {
            "Owned": {"Type": "AWS::SNS::Topic", "Properties": {"TopicName": owned_name}},
            "OwnedAccess": {"Type": "AWS::SNS::TopicPolicy", "Properties": {
                "Topics": [{"Ref": "Owned"}], "PolicyDocument": _document({"Ref": "Owned"})}},
            "OutsideAccess": {"Type": "AWS::SNS::TopicPolicy", "Properties": {
                "Topics": [outside_arn], "PolicyDocument": _document(outside_arn)}},
        },
    })
    stack = ctx.unique_name("sim2real-xsvc-tpol-stack-")
    stack_id = cfn.create_stack(StackName=stack, TemplateBody=template, Tags=_STACK_TAGS)["StackId"]
    ctx.on_cleanup(lambda: _drop_stack(cfn, stack))
    status = _settle(cfn, stack)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}, expected CREATE_COMPLETE; failed resources "
        f"{_failures(cfn, stack)!r}"
    )

    # The policy reached both topics.
    partition = outside_arn.split(":")[1]
    owned_arn = f"arn:{partition}:sns:{ctx.region}:{ctx.account}:{owned_name}"
    for arn, label in ((owned_arn, "stack's topic"), (outside_arn, "outside topic")):
        sids = _sids(sns, arn)
        assert sids == [_SID], f"the {label}'s policy statements are {sids!r}, expected [{_SID!r}]"

    # Control: the stack's own topic carries the stack tags and all three system tags.
    owned_tags = _tags_once_present(sns, owned_arn, _SYSTEM_KEYS + ("sim2real-layer",))
    want_system = {"aws:cloudformation:stack-name": stack, "aws:cloudformation:stack-id": stack_id,
                   "aws:cloudformation:logical-id": "Owned"}
    assert {k: owned_tags.get(k) for k in _SYSTEM_KEYS} == want_system, (
        f"the stack's topic system tags are {owned_tags!r}; expected {want_system!r} among them"
    )
    assert owned_tags.get("sim2real-layer") == "stack", f"the stack tag on the stack's topic: {owned_tags!r}"

    # The outside topic keeps exactly the tags it was created with, read after the control converged.
    outside_tags = _tag_map(sns, outside_arn)
    assert outside_tags == _OWN_TAG, (
        f"the topic the TopicPolicy governs must keep only {_OWN_TAG!r}, it reads {outside_tags!r}"
    )

    # Deleting the stack withdraws the statement from the outside topic and leaves its tags alone.
    _drop_stack(cfn, stack)
    sids = _sids(sns, outside_arn)
    assert _SID not in sids, f"after the stack's delete the outside topic still holds {sids!r}"
    outside_tags = _tag_map(sns, outside_arn)
    assert outside_tags == _OWN_TAG, f"after the stack's delete the outside topic's tags are {outside_tags!r}"
    gone = _gone_soon(lambda: sns.get_topic_attributes(TopicArn=owned_arn))
    assert gone == ("NotFound", "Topic does not exist"), (
        f"the stack's topic after its delete: GetTopicAttributes answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
