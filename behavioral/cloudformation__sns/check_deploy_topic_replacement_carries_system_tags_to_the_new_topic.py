"""deploy-topic-replacement-carries-system-tags-to-the-new-topic."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-topic-replacement-carries-system-tags-to-the-new-topic"
GROUP = "deploy"
SERVICES = ["cloudformation", "sns"]


def _doc(topic_name: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Relay": {"Type": "AWS::SNS::Topic", "Properties": {"TopicName": topic_name}}},
    })


def _quiesce(cfn, stack_id: str, budget_s: float) -> str:
    """Status of the stack after its current operation finishes."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack remained {status!r} past {budget_s:.0f}s")
        time.sleep(2)


def _tear_down(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    status = _quiesce(cfn, stack_id, 240)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack deletion settled at {status!r}")


def _topic_of(cfn, stack_id: str) -> str:
    return cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Relay")[
        "StackResourceDetail"]["PhysicalResourceId"]


def _tags_on(sns, arn: str) -> dict[str, str]:
    return {t["Key"]: t["Value"] for t in sns.list_tags_for_resource(ResourceArn=arn)["Tags"]}


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; a success raises."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Renaming a stack's topic replaces it: the new topic carries the same stack-id and logical-id
    system tags and the updated stack tag, and the replaced topic no longer exists.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-resource-tags.html
    """
    cfn = ctx.client("cloudformation")
    sns = ctx.client("sns")
    stack = ctx.unique_name("sim2real-xsvc-repl-")
    first_name = ctx.unique_name("sim2real-xsvc-repl-a-")
    second_name = ctx.unique_name("sim2real-xsvc-repl-b-")

    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=_doc(first_name), Tags=[{"Key": "sim2real", "Value": "first"}]
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _tear_down(cfn, sid))
    status = _quiesce(cfn, stack_id, 300)
    assert status == "CREATE_COMPLETE", f"create ended {status!r}, expected CREATE_COMPLETE"
    old_arn = _topic_of(cfn, stack_id)
    system = {
        "aws:cloudformation:stack-name": stack,
        "aws:cloudformation:stack-id": stack_id,
        "aws:cloudformation:logical-id": "Relay",
    }
    first = _tags_on(sns, old_arn)
    assert first == {**system, "sim2real": "first"}, f"original topic tags {first!r}"

    cfn.update_stack(
        StackName=stack_id, TemplateBody=_doc(second_name), Tags=[{"Key": "sim2real", "Value": "second"}]
    )
    status = _quiesce(cfn, stack_id, 300)
    assert status == "UPDATE_COMPLETE", f"update ended {status!r}, expected UPDATE_COMPLETE"

    new_arn = _topic_of(cfn, stack_id)
    assert new_arn != old_arn, "renaming TopicName kept the same physical topic"
    assert new_arn.endswith(f":{second_name}"), f"replacement topic ARN does not end in the new name: {new_arn.rsplit(':', 1)[-1]!r}"
    second = _tags_on(sns, new_arn)
    assert second == {**system, "sim2real": "second"}, f"replacement topic tags {second!r}"
    shown = sns.get_topic_attributes(TopicArn=new_arn)["Attributes"]["TopicArn"]
    assert shown == new_arn, "the replacement topic reads back under another ARN"

    gone = _refused(lambda: sns.get_topic_attributes(TopicArn=old_arn))
    assert gone == ("NotFound", "Topic does not exist"), f"reading the replaced topic gave {gone!r}"
    gone = _refused(lambda: sns.publish(TopicArn=old_arn, Message="after replacement"))
    assert gone == ("NotFound", "Topic does not exist"), f"publishing to the replaced topic gave {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
