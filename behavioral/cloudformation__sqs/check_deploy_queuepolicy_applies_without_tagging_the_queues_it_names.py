"""deploy-queuepolicy-applies-without-tagging-the-queues-it-names."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-queuepolicy-applies-without-tagging-the-queues-it-names"
GROUP = "deploy"
SERVICES = ["cloudformation", "sqs"]

_LABEL = "cfn-queuepolicy-system-tags"
_SID = "OwnAccountMaySend"
_GONE = "AWS.SimpleQueueService.NonExistentQueue"


def _guard(undo, *gone: str):
    """Cleanup wrapper: only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _drop_stack(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _settle(cfn, stack_id: str, done: set[str], budget_s: float = 300.0) -> str:
    """Poll the stack until its status leaves the in-progress family; return that status."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s}s, wanted one of {done!r}")
        time.sleep(5)


def _policy_sids(sqs, url: str, budget_s: float = 60.0) -> list[str]:
    """Statement Sids of the queue's Policy attribute, polled until a Policy is reported."""
    deadline = time.monotonic() + budget_s
    while True:
        attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["Policy"]).get("Attributes", {})
        if "Policy" in attrs:
            return sorted(s.get("Sid", "") for s in json.loads(attrs["Policy"])["Statement"])
        if time.monotonic() > deadline:
            raise AssertionError(f"no Policy attribute appeared on a queue within {budget_s}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An AWS::SQS::QueuePolicy is untaggable: it applies its statement to every queue it names,
    yet stack tags reach only the stack's own queue and a named outside queue keeps exactly its
    own tags, with no aws:cloudformation:* key added anywhere."""
    cfn = ctx.client("cloudformation")
    sqs = ctx.client("sqs")

    outside_tags = {"sim2real": _LABEL, "sim2real-origin": "sdk"}
    outside_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-outside-"), tags=outside_tags)["QueueUrl"]
    ctx.on_cleanup(_guard(lambda u=outside_url: sqs.delete_queue(QueueUrl=u), _GONE))

    stack = ctx.unique_name("sim2real-xsvc-qpol-")
    owned_name = ctx.unique_name("sim2real-xsvc-owned-")
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Owned": {"Type": "AWS::SQS::Queue", "Properties": {"QueueName": owned_name}},
            "Grant": {
                "Type": "AWS::SQS::QueuePolicy",
                "Properties": {
                    "Queues": [{"Ref": "Owned"}, outside_url],
                    "PolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [{
                            "Sid": _SID,
                            "Effect": "Allow",
                            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                            "Action": "sqs:SendMessage",
                            # one Resource per statement: a name pattern covering both queues
                            "Resource": {"Fn::Sub": "arn:${AWS::Partition}:sqs:${AWS::Region}:"
                                                    "${AWS::AccountId}:sim2real-xsvc-*"},
                        }],
                    },
                },
            },
        },
        "Outputs": {"OwnedUrl": {"Value": {"Ref": "Owned"}}},
    }
    stack_tags = [{"Key": "sim2real", "Value": _LABEL}, {"Key": "sim2real-layer", "Value": "stack"}]
    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=json.dumps(template), Tags=stack_tags)["StackId"]
    ctx.on_cleanup(_guard(lambda s=stack_id: _drop_stack(cfn, s), "ValidationError"))

    status = _settle(cfn, stack_id, {"CREATE_COMPLETE"})
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}, expected 'CREATE_COMPLETE'"
    outputs = {o["OutputKey"]: o["OutputValue"]
               for o in cfn.describe_stacks(StackName=stack_id)["Stacks"][0].get("Outputs", [])}
    owned_url = outputs["OwnedUrl"]

    grant_id = cfn.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Grant")["StackResourceDetail"]["PhysicalResourceId"]
    assert grant_id not in (owned_url, outside_url), (
        f"the QueuePolicy's physical id must be its own generated id, not a queue URL; got a "
        f"queue URL ({'owned' if grant_id == owned_url else 'outside'})")

    for which, url in (("owned", owned_url), ("outside", outside_url)):
        sids = _policy_sids(sqs, url)
        assert sids == [_SID], f"the {which} queue's Policy has statement Sids {sids!r}, want [{_SID!r}]"

    owned_tags = sqs.list_queue_tags(QueueUrl=owned_url).get("Tags", {})
    want_owned = {t["Key"]: t["Value"] for t in stack_tags}
    assert owned_tags == want_owned, (
        f"the stack's own queue must carry exactly the stack tags {want_owned!r}, got {owned_tags!r}")

    outside_now = sqs.list_queue_tags(QueueUrl=outside_url).get("Tags", {})
    assert outside_now == outside_tags, (
        f"the outside queue named only by the QueuePolicy must keep exactly {outside_tags!r}, "
        f"got {outside_now!r}")
    system = sorted(k for k in list(owned_tags) + list(outside_now) if k.startswith("aws:"))
    assert system == [], f"no aws:* tag may be applied to either queue, found {system!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
