"""deploy-queue-policy-id-stays-bound-to-getatt-and-identical-update-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-queue-policy-id-stays-bound-to-getatt-and-identical-update-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "sqs"]


def _template(account: str, sid: str) -> str:
    """A queue, a QueuePolicy with one statement ``sid`` and outputs reading the policy's Id."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "InboxQueue": {
                "Type": "AWS::SQS::Queue",
                "Properties": {"Tags": [{"Key": "sim2real", "Value": "queue-policy-id"}]},
            },
            "InboxPolicy": {
                "Type": "AWS::SQS::QueuePolicy",
                "Properties": {
                    "Queues": [{"Ref": "InboxQueue"}],
                    "PolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [{
                            "Sid": sid,
                            "Effect": "Allow",
                            "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
                            "Action": "sqs:SendMessage",
                            "Resource": {"Fn::GetAtt": ["InboxQueue", "Arn"]},
                        }],
                    },
                },
            },
        },
        "Outputs": {
            "PolicyId": {"Value": {"Fn::GetAtt": ["InboxPolicy", "Id"]}},
            "PolicyRef": {"Value": {"Ref": "InboxPolicy"}},
            "InboxUrl": {"Value": {"Ref": "InboxQueue"}},
        },
    })


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"call was expected to be refused but returned {got!r}")


def _settled(cf, stack_id, done, budget_s=600.0):
    """Read DescribeStacks every 3 s until the status leaves its in-progress form; return it."""
    stop = time.monotonic() + budget_s
    while True:
        stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            assert stack["StackStatus"] in done, (
                f"stack ended {stack['StackStatus']!r}: {stack.get('StackStatusReason')!r}"
            )
            return stack
        if time.monotonic() > stop:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {budget_s:.0f}s")
        time.sleep(3)


def _drop_stack(cf, stack_id):
    """Delete the stack by its id and raise unless it reaches DELETE_COMPLETE."""
    cf.delete_stack(StackName=stack_id)
    _settled(cf, stack_id, {"DELETE_COMPLETE"}, budget_s=900.0)


def _policy_view(cf, sqs, stack):
    """(GetAtt Id, Ref, physical id, statement Sids on the queue) for the deployed stack."""
    outputs = {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}
    physical = cf.describe_stack_resource(
        StackName=stack["StackId"], LogicalResourceId="InboxPolicy"
    )["StackResourceDetail"]["PhysicalResourceId"]
    raw = sqs.get_queue_attributes(
        QueueUrl=outputs["InboxUrl"], AttributeNames=["Policy"]
    )["Attributes"]["Policy"]
    sids = [s["Sid"] for s in json.loads(raw)["Statement"]]
    return outputs["PolicyId"], outputs["PolicyRef"], physical, sids, outputs["InboxUrl"]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """A QueuePolicy's service-set Id is what Fn::GetAtt Id and Ref return, before and after an
    update; resubmitting the identical template is refused and leaves the stack as it was.
    """
    cf = ctx.client("cloudformation")
    sqs = ctx.client("sqs")
    stack_name = ctx.unique_name("sim2real-xsvc-qpolicyid-")
    first_body = _template(ctx.account, "OwnAccountSendsV1")

    stack_id = cf.create_stack(
        StackName=stack_name, TemplateBody=first_body, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop_stack(cf, sid))
    created = _settled(cf, stack_id, {"CREATE_COMPLETE"})

    got_id, ref, physical, sids, url = _policy_view(cf, sqs, created)
    assert got_id, "Fn::GetAtt InboxPolicy.Id resolved to an empty string"
    assert got_id == ref == physical, (
        f"GetAtt Id {got_id!r}, Ref {ref!r} and the physical id {physical!r} of the policy differ"
    )
    assert got_id != url, "the policy's Id is its queue's URL rather than an identifier of its own"
    assert sids == ["OwnAccountSendsV1"], f"the queue carries statements {sids!r} after create"

    refused = _refusal(lambda: cf.update_stack(StackName=stack_id, TemplateBody=first_body))
    assert refused == ("ValidationError", "No updates are to be performed."), (
        f"resubmitting the deployed template was answered with {refused!r}"
    )
    unchanged = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    assert unchanged["StackStatus"] == "CREATE_COMPLETE", (
        f"the refused update moved the stack to {unchanged['StackStatus']!r}"
    )

    cf.update_stack(StackName=stack_id, TemplateBody=_template(ctx.account, "OwnAccountSendsV2"))
    updated = _settled(cf, stack_id, {"UPDATE_COMPLETE"})
    new_id, new_ref, new_physical, new_sids, new_url = _policy_view(cf, sqs, updated)
    assert new_sids == ["OwnAccountSendsV2"], f"the queue carries statements {new_sids!r} after update"
    assert new_url == url, "the policy-only update replaced the queue"
    assert new_id == new_ref == new_physical, (
        f"after the update GetAtt Id {new_id!r}, Ref {new_ref!r} and the physical id "
        f"{new_physical!r} differ"
    )
    assert new_id == got_id, "the in-place policy update changed the policy's Id"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
