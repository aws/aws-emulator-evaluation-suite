"""deploy-stack-queue-caller-tag-in-aws-namespace-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError, WaiterError

from behavioral_harness import tags

CHECK = "deploy-stack-queue-caller-tag-in-aws-namespace-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "sqs"]

_RESERVED = "aws:cloudformation:stack-name"
_NEIGHBOUR = "cloudformation:stack-name"
_REFUSAL = ("InvalidParameterValue", "Caller is an end user and not allowed to mutate system tags")


def _refused(call) -> tuple:
    """(code, message) of the refusal ``call`` raises; returning normally is a failure."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {reply!r}")


def _state(cf, stack_id: str) -> str:
    return cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def _tear_down(cf, stack_id: str) -> None:
    cf.delete_stack(StackName=stack_id)
    try:
        cf.get_waiter("stack_delete_complete").wait(
            StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 300})
    except WaiterError as exc:
        raise AssertionError(f"stack delete ended at {_state(cf, stack_id)!r}") from exc


@tags("axis:rejection", "cap:c2", "concern:deploy", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """On a queue a stack provisions, TagQueue refuses a key in the reserved aws: namespace and
    leaves the stack's tags as they were, while the same key without the aws: prefix is stored.
    """
    cf = ctx.client("cloudformation")
    sqs = ctx.client("sqs")
    stack_name = ctx.unique_name("sim2real-xsvc-qns-")
    queue_name = ctx.unique_name("sim2real-xsvc-qnsq-")
    stack_tags = {"sim2real": CHECK}
    body = json.dumps({
        "Resources": {
            "Holder": {"Type": "AWS::SQS::Queue", "Properties": {"QueueName": queue_name}},
        },
        "Outputs": {"HolderUrl": {"Value": {"Ref": "Holder"}}},
    })

    stack_id = cf.create_stack(
        StackName=stack_name, TemplateBody=body,
        Tags=[{"Key": k, "Value": v} for k, v in stack_tags.items()],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _tear_down(cf, sid))
    try:
        cf.get_waiter("stack_create_complete").wait(
            StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    except WaiterError as exc:
        raise AssertionError(f"the queue stack ended in {_state(cf, stack_id)!r}") from exc

    outputs = cf.describe_stacks(StackName=stack_id)["Stacks"][0].get("Outputs", [])
    urls = [o["OutputValue"] for o in outputs if o["OutputKey"] == "HolderUrl"]
    assert len(urls) == 1, f"stack outputs held {len(urls)} HolderUrl values"
    url = urls[0]
    assert url == sqs.get_queue_url(QueueName=queue_name)["QueueUrl"], (
        "the HolderUrl output is not the URL SQS resolves for the queue name")

    before = sqs.list_queue_tags(QueueUrl=url).get("Tags", {})
    assert before == stack_tags, f"the stack's queue starts with tags {before!r}"

    got = _refused(lambda: sqs.tag_queue(QueueUrl=url, Tags={_RESERVED: stack_name}))
    assert got == _REFUSAL, f"TagQueue with key {_RESERVED!r} answered {got!r}, expected {_REFUSAL!r}"

    after_refusal = sqs.list_queue_tags(QueueUrl=url).get("Tags", {})
    assert after_refusal == stack_tags, (
        f"after the refused TagQueue the queue carries {after_refusal!r}, expected {stack_tags!r}")

    sqs.tag_queue(QueueUrl=url, Tags={_NEIGHBOUR: stack_name})
    want = {**stack_tags, _NEIGHBOUR: stack_name}
    final = {}
    for _ in range(10):  # a tag write may take a moment to show in ListQueueTags
        final = sqs.list_queue_tags(QueueUrl=url).get("Tags", {})
        if final == want:
            break
        time.sleep(1)
    assert final == want, (
        f"after tagging {_NEIGHBOUR!r} the queue carries keys {sorted(final)!r}, "
        f"expected {sorted(want)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
