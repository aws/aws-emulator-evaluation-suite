"""join-with-conditional-no-value-element-keeps-remaining-elements."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "join-with-conditional-no-value-element-keeps-remaining-elements"
GROUP = "intrinsics"
SERVICES = ["cloudformation", "sqs"]

_TERMINAL_BUDGET_S = 240.0


def _wait_terminal(cfn, stack_id: str) -> dict:
    deadline = time.monotonic() + _TERMINAL_BUDGET_S
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {_TERMINAL_BUDGET_S}s")
        time.sleep(2)


def _delete_stack(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    final = _wait_terminal(cfn, stack_id)
    if final["StackStatus"] != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final['StackStatus']!r}")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An Fn::If that returns AWS::NoValue inside an Fn::Join list removes only that element: the
    queue is named from the remaining parts and the output carries the same joined string.
    """
    cfn = ctx.client("cloudformation")
    sqs = ctx.client("sqs")
    stack = ctx.unique_name("sim2real-behav-joinnv-")
    prefix = ctx.unique_name("sim2real-jnv-")
    expected_name = f"{prefix}-tail"
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Conditions": {"Never": {"Fn::Equals": ["a", "b"]}},
        "Resources": {
            "Queue": {
                "Type": "AWS::SQS::Queue",
                "Properties": {
                    "QueueName": {"Fn::Join": ["-", [
                        prefix,
                        {"Fn::If": ["Never", "middle", {"Ref": "AWS::NoValue"}]},
                        "tail",
                    ]]},
                    "Tags": [{"Key": "sim2real", "Value": "true"}],
                },
            },
        },
        "Outputs": {
            "Joined": {"Value": {"Fn::Join": ["-", [
                prefix, {"Fn::If": ["Never", "middle", {"Ref": "AWS::NoValue"}]}, "tail",
            ]]}},
        },
    }
    stack_id = cfn.create_stack(StackName=stack, TemplateBody=json.dumps(template))["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _delete_stack(cfn, sid))
    done = _wait_terminal(cfn, stack_id)
    assert done["StackStatus"] == "CREATE_COMPLETE", (
        f"stack ended {done['StackStatus']!r}: {done.get('StackStatusReason')!r}"
    )
    outputs = {o["OutputKey"]: o.get("OutputValue") for o in done.get("Outputs") or []}
    assert outputs == {"Joined": expected_name}, (
        f"outputs were {outputs!r}, expected the joined string {expected_name!r}"
    )
    url = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Queue")[
        "StackResourceDetail"]["PhysicalResourceId"]
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]
    actual_name = attrs["QueueArn"].rsplit(":", 1)[-1]
    assert actual_name == expected_name, (
        f"the queue is named {actual_name!r}; the joined QueueName was {expected_name!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
