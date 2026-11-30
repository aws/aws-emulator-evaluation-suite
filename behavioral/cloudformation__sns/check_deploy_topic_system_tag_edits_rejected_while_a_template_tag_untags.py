"""deploy-topic-system-tag-edits-rejected-while-a-template-tag-untags."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-topic-system-tag-edits-rejected-while-a-template-tag-untags"
GROUP = "deploy"
SERVICES = ["cloudformation", "sns"]


def _stack_body(topic_name: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Alerts": {
                "Type": "AWS::SNS::Topic",
                "Properties": {
                    "TopicName": topic_name,
                    "Tags": [{"Key": "costcentre", "Value": "4410"}, {"Key": "sim2real", "Value": CHECK}],
                },
            },
        },
    })


def _wait_done(cfn, stack_id: str, budget_s: float) -> str:
    """Read the stack until no operation is in progress, then return its status."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"the stack was still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _delete_stack(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    status = _wait_done(cfn, stack_id, 240)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"deleting the stack finished as {status!r}")


def _rejection(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; raises if it succeeds."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted where a refusal was expected: {out!r}")


def _tag_map(sns, arn: str) -> dict[str, str]:
    return {t["Key"]: t["Value"] for t in sns.list_tags_for_resource(ResourceArn=arn)["Tags"]}


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """SNS refuses to remove or overwrite the aws:cloudformation:* tags CloudFormation put on a
    stack's topic, while removing a tag the template declared succeeds.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-resource-tags.html
    """
    cfn = ctx.client("cloudformation")
    sns = ctx.client("sns")
    stack = ctx.unique_name("sim2real-xsvc-systag-")
    topic_name = ctx.unique_name("sim2real-xsvc-systag-t-")

    stack_id = cfn.create_stack(StackName=stack, TemplateBody=_stack_body(topic_name))["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _delete_stack(cfn, sid))
    status = _wait_done(cfn, stack_id, 300)
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}, expected CREATE_COMPLETE"
    topic_arn = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Alerts")[
        "StackResourceDetail"]["PhysicalResourceId"]

    deployed = {
        "costcentre": "4410",
        "sim2real": CHECK,
        "aws:cloudformation:stack-name": stack,
        "aws:cloudformation:stack-id": stack_id,
        "aws:cloudformation:logical-id": "Alerts",
    }
    before = _tag_map(sns, topic_arn)
    assert before == deployed, f"deployed topic tags {before!r}, expected {deployed!r}"

    system_refusal = (
        "InvalidParameter",
        "Invalid parameter: Tags Reason: Caller is an end user and not allowed to mutate system tags",
    )
    got = _rejection(lambda: sns.untag_resource(ResourceArn=topic_arn, TagKeys=["aws:cloudformation:stack-name"]))
    assert got == system_refusal, f"untagging aws:cloudformation:stack-name gave {got!r}"
    got = _rejection(lambda: sns.tag_resource(
        ResourceArn=topic_arn, Tags=[{"Key": "aws:cloudformation:logical-id", "Value": "Elsewhere"}]))
    assert got == system_refusal, f"overwriting aws:cloudformation:logical-id gave {got!r}"
    # One system key spoils the whole request: the template tag beside it is kept too.
    got = _rejection(lambda: sns.untag_resource(
        ResourceArn=topic_arn, TagKeys=["costcentre", "aws:cloudformation:stack-id"]))
    assert got == system_refusal, f"a mixed untag naming a system key gave {got!r}"
    held = _tag_map(sns, topic_arn)
    assert held == deployed, f"tags after three refused edits {held!r}, expected {deployed!r}"

    # Positive control: the same untag without the system key removes the template tag.
    sns.untag_resource(ResourceArn=topic_arn, TagKeys=["costcentre"])
    remaining = {k: v for k, v in deployed.items() if k != "costcentre"}
    deadline = time.monotonic() + 30
    while True:
        now = _tag_map(sns, topic_arn)
        if now == remaining or time.monotonic() > deadline:
            break
        time.sleep(1)
    assert now == remaining, f"after untagging costcentre the topic carries {now!r}, expected {remaining!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
