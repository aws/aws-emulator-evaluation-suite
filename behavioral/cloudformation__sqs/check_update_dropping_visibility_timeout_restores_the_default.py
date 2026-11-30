"""update-dropping-visibility-timeout-restores-the-default."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "update-dropping-visibility-timeout-restores-the-default"
GROUP = "property-removal"
SERVICES = ["cloudformation", "sqs"]

_TERMINAL_BUDGET_S = 240.0
_SQS_DEFAULT_VISIBILITY = "30"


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


def _template(props: dict) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Queue": {"Type": "AWS::SQS::Queue", "Properties": props}},
    })


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """Removing VisibilityTimeout from a queue's template updates the same queue in place to the
    Amazon SQS default of 30 seconds and the update completes.
    """
    cfn = ctx.client("cloudformation")
    sqs = ctx.client("sqs")
    stack = ctx.unique_name("sim2real-behav-sqsdrop-")
    tagged = {"Tags": [{"Key": "sim2real", "Value": "true"}]}
    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=_template({"VisibilityTimeout": 75, **tagged})
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _delete_stack(cfn, sid))
    created = _wait_terminal(cfn, stack_id)
    assert created["StackStatus"] == "CREATE_COMPLETE", (
        f"create ended {created['StackStatus']!r}: {created.get('StackStatusReason')!r}"
    )
    url = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Queue")[
        "StackResourceDetail"]["PhysicalResourceId"]
    before = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["VisibilityTimeout"])["Attributes"]
    assert before["VisibilityTimeout"] == "75", f"created queue attributes {before!r}"

    cfn.update_stack(StackName=stack_id, TemplateBody=_template(tagged))
    updated = _wait_terminal(cfn, stack_id)
    assert updated["StackStatus"] == "UPDATE_COMPLETE", (
        f"update ended {updated['StackStatus']!r}: {updated.get('StackStatusReason')!r}"
    )
    after_url = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Queue")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert after_url == url, f"the queue was replaced: {url!r} became {after_url!r}"
    after = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["VisibilityTimeout"])["Attributes"]
    assert after["VisibilityTimeout"] == _SQS_DEFAULT_VISIBILITY, (
        f"VisibilityTimeout after removal is {after['VisibilityTimeout']!r}, "
        f"expected the default {_SQS_DEFAULT_VISIBILITY!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
