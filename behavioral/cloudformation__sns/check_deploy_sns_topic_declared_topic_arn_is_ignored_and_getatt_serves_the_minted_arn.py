"""deploy-sns-topic-declared-topic-arn-is-ignored-and-getatt-serves-the-minted-arn."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-sns-topic-declared-topic-arn-is-ignored-and-getatt-serves-the-minted-arn"
GROUP = "deploy"
SERVICES = ["cloudformation", "sns"]

_STACK_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_DONE = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}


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


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """AWS::SNS::Topic's TopicArn is read-only: a TopicArn the template declares is not applied, and
    Ref, Fn::GetAtt and the physical id all carry the ARN SNS minted from TopicName.
    """
    cfn = ctx.client("cloudformation")
    sns = ctx.client("sns")

    topic_name = ctx.unique_name("sim2real-xsvc-arnro-")
    declared_name = f"{topic_name}-declared"
    template = json.dumps({
        "Resources": {"Notices": {"Type": "AWS::SNS::Topic", "Properties": {
            "TopicName": topic_name,
            "TopicArn": {"Fn::Sub": "arn:${AWS::Partition}:sns:${AWS::Region}:${AWS::AccountId}:"
                                    + declared_name},
        }}},
        "Outputs": {
            "ViaGetAtt": {"Value": {"Fn::GetAtt": ["Notices", "TopicArn"]}},
            "ViaRef": {"Value": {"Ref": "Notices"}},
        },
    })
    # Runs after the stack delete, which leaves a topic created under a declared TopicArn behind.
    ctx.on_cleanup(lambda: sns.delete_topic(
        TopicArn=f"arn:{sns.meta.partition}:sns:{ctx.region}:{ctx.account}:{topic_name}"))
    stack = ctx.unique_name("sim2real-xsvc-arnro-stack-")
    stack_id = cfn.create_stack(StackName=stack, TemplateBody=template, Tags=_STACK_TAGS)["StackId"]
    ctx.on_cleanup(lambda: _drop_stack(cfn, stack))
    partition = stack_id.split(":")[1]
    minted = f"arn:{partition}:sns:{ctx.region}:{ctx.account}:{topic_name}"
    status = _settle(cfn, stack)
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}, expected CREATE_COMPLETE"

    outputs = {o["OutputKey"]: o["OutputValue"]
               for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    assert outputs.get("ViaGetAtt") == minted, (
        f"Fn::GetAtt Notices.TopicArn gave {outputs.get('ViaGetAtt')!r}, expected the ARN of "
        f"topic {topic_name!r}"
    )
    assert outputs.get("ViaRef") == minted, (
        f"Ref Notices gave {outputs.get('ViaRef')!r}, expected the ARN of topic {topic_name!r}"
    )
    physical = cfn.describe_stack_resource(
        StackName=stack, LogicalResourceId="Notices")["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == minted, f"the topic's physical id is {physical!r}, expected its minted ARN"

    served = sns.get_topic_attributes(TopicArn=minted)["Attributes"]
    assert served.get("TopicArn") == minted, (
        f"SNS reports TopicArn {served.get('TopicArn')!r} for the stack's topic"
    )
    declared_arn = f"arn:{partition}:sns:{ctx.region}:{ctx.account}:{declared_name}"
    got = _refusal(lambda: sns.get_topic_attributes(TopicArn=declared_arn))
    assert got == ("NotFound", "Topic does not exist"), (
        f"no topic may exist under the declared TopicArn; GetTopicAttributes answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
