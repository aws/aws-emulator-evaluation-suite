"""deploy-subscription-arn-tag-calls-rejected-while-its-topic-carries-stack-tags."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-subscription-arn-tag-calls-rejected-while-its-topic-carries-stack-tags"
GROUP = "deploy"
SERVICES = ["cloudformation", "sns", "sqs"]

_UNTAGGABLE = ("InvalidParameter", "Invalid parameter: The given ARN is not supported by tagging operations")


def _body(topic_name: str, queue_name: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Feed": {"Type": "AWS::SNS::Topic", "Properties": {"TopicName": topic_name}},
            "Sink": {"Type": "AWS::SQS::Queue", "Properties": {"QueueName": queue_name}},
            "Inbox": {
                "Type": "AWS::SNS::Subscription",
                "Properties": {
                    "TopicArn": {"Ref": "Feed"},
                    "Protocol": "sqs",
                    "Endpoint": {"Fn::GetAtt": ["Sink", "Arn"]},
                },
            },
        },
    })


def _settle(cfn, stack_id: str, budget_s: float) -> str:
    """Poll the stack until its status leaves every *_IN_PROGRESS state; return that status."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _drop_stack(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    final = _settle(cfn, stack_id, 240)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended in {final!r}")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {got!r}")


def _physical(cfn, stack_id: str, logical: str) -> str:
    res = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId=logical)
    return res["StackResourceDetail"]["PhysicalResourceId"]


def _until_gone(read, budget_s: float) -> tuple[str, str]:
    """Poll ``read`` until it raises; return that error's (code, message)."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"still readable {budget_s:.0f}s after the stack delete completed")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack's topic carries the stack tag and CloudFormation's system tags, but the subscription
    it deploys is no taggable resource: tag reads and writes on its ARN are refused.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-resource-tags.html
    """
    cfn = ctx.client("cloudformation")
    sns = ctx.client("sns")
    stack = ctx.unique_name("sim2real-xsvc-subtag-")
    topic_name = ctx.unique_name("sim2real-xsvc-subtag-t-")
    queue_name = ctx.unique_name("sim2real-xsvc-subtag-q-")
    marker = ctx.unique_name("v-")

    stack_id = cfn.create_stack(
        StackName=stack,
        TemplateBody=_body(topic_name, queue_name),
        Tags=[{"Key": "sim2real", "Value": marker}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop_stack(cfn, sid))
    status = _settle(cfn, stack_id, 300)
    assert status == "CREATE_COMPLETE", f"stack ended in {status!r}, expected CREATE_COMPLETE"

    topic_arn = _physical(cfn, stack_id, "Feed")
    sub_arn = _physical(cfn, stack_id, "Inbox")
    assert sub_arn.startswith(f"{topic_arn}:"), (
        f"subscription physical id does not extend its topic ARN: {sub_arn.count(':')} colons"
    )

    # Positive control: the taggable resource in the same stack got every tag.
    topic_tags = {t["Key"]: t["Value"] for t in sns.list_tags_for_resource(ResourceArn=topic_arn)["Tags"]}
    expected = {
        "sim2real": marker,
        "aws:cloudformation:stack-name": stack,
        "aws:cloudformation:stack-id": stack_id,
        "aws:cloudformation:logical-id": "Feed",
    }
    assert topic_tags == expected, f"topic tags {topic_tags!r}, expected {expected!r}"

    attrs = sns.get_subscription_attributes(SubscriptionArn=sub_arn)["Attributes"]
    seen = (attrs.get("TopicArn") == topic_arn, attrs.get("Protocol"), attrs.get("PendingConfirmation"))
    assert seen == (True, "sqs", "false"), (
        f"subscription (topic match, protocol, pending) was {seen!r}, expected (True, 'sqs', 'false')"
    )

    # Positive control for the writes: the same TagResource and UntagResource succeed on the topic.
    sns.tag_resource(ResourceArn=topic_arn, Tags=[{"Key": "owner", "Value": marker}])
    tagged = {t["Key"]: t["Value"] for t in sns.list_tags_for_resource(ResourceArn=topic_arn)["Tags"]}
    assert tagged == {**expected, "owner": marker}, f"topic tags after TagResource {tagged!r}"
    sns.untag_resource(ResourceArn=topic_arn, TagKeys=["owner"])
    untagged = {t["Key"]: t["Value"] for t in sns.list_tags_for_resource(ResourceArn=topic_arn)["Tags"]}
    assert untagged == expected, f"topic tags after UntagResource {untagged!r}, expected {expected!r}"

    got = _refusal(lambda: sns.list_tags_for_resource(ResourceArn=sub_arn))
    assert got == _UNTAGGABLE, f"ListTagsForResource on the subscription ARN gave {got!r}"
    got = _refusal(lambda: sns.tag_resource(ResourceArn=sub_arn, Tags=[{"Key": "sim2real", "Value": marker}]))
    assert got == _UNTAGGABLE, f"TagResource on the subscription ARN gave {got!r}"
    got = _refusal(lambda: sns.untag_resource(ResourceArn=sub_arn, TagKeys=["sim2real"]))
    assert got == _UNTAGGABLE, f"UntagResource on the subscription ARN gave {got!r}"

    after = sns.get_subscription_attributes(SubscriptionArn=sub_arn)["Attributes"]
    assert after.get("TopicArn") == topic_arn, f"subscription after the refused calls: {after!r}"

    cfn.delete_stack(StackName=stack_id)
    final = _settle(cfn, stack_id, 240)
    assert final == "DELETE_COMPLETE", f"stack delete ended in {final!r}"
    got = _until_gone(lambda: sns.get_subscription_attributes(SubscriptionArn=sub_arn), 120)
    assert got == ("NotFound", "Subscription does not exist"), f"reading the deleted subscription gave {got!r}"
    got = _refusal(lambda: sns.get_topic_attributes(TopicArn=topic_arn))
    assert got == ("NotFound", "Topic does not exist"), f"reading the deleted topic gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
