"""deploy-cfn-queueinlinepolicy-target-queue-gets-no-stack-or-system-tags."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-queueinlinepolicy-target-queue-gets-no-stack-or-system-tags"
GROUP = "deploy"
SERVICES = ["cloudformation", "sqs"]

_ENDED = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
          "DELETE_COMPLETE", "DELETE_FAILED"}


def _final_status(cfn, stack_id: str, budget_s: float = 360.0) -> str:
    deadline = time.monotonic() + budget_s
    seen = None
    while time.monotonic() < deadline:
        seen = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if seen in _ENDED:
            return seen
        time.sleep(4)
    raise AssertionError(f"stack still {seen!r} after {budget_s}s")


def _tear_stack(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    ended = _final_status(cfn, stack_id)
    if ended != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete finished as {ended!r}")


def _tear_queue(sqs, url: str) -> None:
    try:
        sqs.delete_queue(QueueUrl=url)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue":
            raise


def _send_grant(account: str, queue_arn: str) -> dict:
    """A same-account SendMessage grant on one queue."""
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "SameAccountProducers",
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
        }],
    }


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A QueueInlinePolicy is not taggable: deploying one attaches its document to the queue but
    puts neither the stack's tags nor aws:cloudformation:* tags on that queue, while a queue the
    same stack creates does receive the stack's tags."""
    cfn = ctx.client("cloudformation")
    sqs = ctx.client("sqs")

    target_name = ctx.unique_name("sim2real-xsvc-ipoltag-")
    target_url = sqs.create_queue(QueueName=target_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(lambda: _tear_queue(sqs, target_url))
    target_arn = sqs.get_queue_attributes(QueueUrl=target_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]

    document = _send_grant(ctx.account, target_arn)
    stack_tags = {"sim2real": CHECK, "cost-centre": "ledger-42"}
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Grant": {"Type": "AWS::SQS::QueueInlinePolicy",
                      "Properties": {"Queue": target_url, "PolicyDocument": document}},
            "Sibling": {"Type": "AWS::SQS::Queue", "Properties": {}},
        },
    }
    stack_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-ipoltag-stk-"),
        TemplateBody=json.dumps(template),
        Tags=[{"Key": k, "Value": v} for k, v in stack_tags.items()],
    )["StackId"]
    ctx.on_cleanup(lambda: _tear_stack(cfn, stack_id))
    status = _final_status(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"the stack must deploy; it ended {status!r}"

    sibling_url = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Sibling")[
        "StackResourceDetail"]["PhysicalResourceId"]
    # Tags written at create can surface a moment later; poll to the expected map.
    deadline = time.monotonic() + 60
    while True:
        sibling_tags = sqs.list_queue_tags(QueueUrl=sibling_url).get("Tags", {})
        if sibling_tags == stack_tags or time.monotonic() > deadline:
            break
        time.sleep(3)
    assert sibling_tags == stack_tags, (
        f"the stack-created queue must carry exactly the stack tags {stack_tags!r}; "
        f"it carries {sibling_tags!r}")

    grant = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Grant")[
        "StackResourceDetail"]
    assert grant["ResourceStatus"] == "CREATE_COMPLETE", (
        f"the inline policy resource reads {grant['ResourceStatus']!r}")
    assert grant["PhysicalResourceId"] == target_url, (
        "the inline policy's physical id must be the url of the queue it attaches to")

    attached = sqs.get_queue_attributes(QueueUrl=target_url, AttributeNames=["Policy"])[
        "Attributes"].get("Policy")
    assert attached is not None and json.loads(attached) == document, (
        f"the target queue must hold the template's policy document; it holds {attached!r}")

    target_tags = sqs.list_queue_tags(QueueUrl=target_url).get("Tags", {})
    system = sorted(k for k in target_tags if k.startswith("aws:cloudformation:"))
    assert system == [], f"the target queue gained CloudFormation system tags {system!r}"
    assert target_tags == {"sim2real": CHECK}, (
        f"the target queue must keep only the tag it was created with; it carries {target_tags!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
