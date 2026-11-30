"""deploy-queueinlinepolicy-queue-change-moves-the-policy-by-replacement."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-queueinlinepolicy-queue-change-moves-the-policy-by-replacement"
GROUP = "deploy"
SERVICES = ["cloudformation", "sqs"]

_SID = "OwnAccountMayEnqueue"


def _template(target: str) -> str:
    """Two stack queues and one inline policy attached to the queue named by ``target``."""
    statement = {
        "Sid": _SID,
        "Effect": "Allow",
        "Principal": {"AWS": {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}},
        "Action": "sqs:SendMessage",
        "Resource": {"Fn::Sub": "arn:${AWS::Partition}:sqs:${AWS::Region}:${AWS::AccountId}:*"},
    }
    body = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "First": {"Type": "AWS::SQS::Queue", "Properties": {}},
            "Second": {"Type": "AWS::SQS::Queue", "Properties": {}},
            "Grant": {
                "Type": "AWS::SQS::QueueInlinePolicy",
                "Properties": {
                    "Queue": {"Ref": target},
                    "PolicyDocument": {"Version": "2012-10-17", "Statement": [statement]},
                },
            },
        },
        "Outputs": {"GrantRef": {"Value": {"Ref": "Grant"}}},
    }
    return json.dumps(body)


def _settle(cfn, stack_id: str, budget_s: float) -> dict:
    """The stack description once its status has left every *_IN_PROGRESS state."""
    deadline = time.monotonic() + budget_s
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _change_set_ready(cfn, cs_id: str, budget_s: float) -> dict:
    """The change set once it has left CREATE_PENDING / CREATE_IN_PROGRESS."""
    deadline = time.monotonic() + budget_s
    while True:
        cs = cfn.describe_change_set(ChangeSetName=cs_id)
        if cs["Status"] not in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
            return cs
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {cs['Status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _sids(sqs, url: str) -> list:
    """Statement Sids of the queue's Policy attribute; [] when it holds no policy."""
    raw = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["Policy"]).get("Attributes", {}).get(
        "Policy")
    if not raw:
        return []
    return [s.get("Sid") for s in json.loads(raw)["Statement"]]


def _poll_sids(sqs, url: str, want: list, budget_s: float = 60.0) -> list:
    """Read the queue's Sids until they equal ``want`` (attributes propagate) or the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _sids(sqs, url)
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(2)


def _delete_stack(cfn, stack_id: str, budget_s: float) -> None:
    """Delete the stack and wait for DELETE_COMPLETE; any other end raises."""
    cfn.delete_stack(StackName=stack_id)
    status = _settle(cfn, stack_id, budget_s)["StackStatus"]
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _refusal_within(fn, budget_s: float = 90.0) -> tuple:
    """(code, message) of the first error ``fn`` raises; still answering after the budget raises."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            fn()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"the call still succeeded {budget_s:.0f}s after the delete")
        time.sleep(2)


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 30))


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Pointing an AWS::SQS::QueueInlinePolicy at another queue is a replacement: the change set
    says so, the policy leaves the first queue for the second, and its physical id and Ref follow.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-sqs-queueinlinepolicy.html
    """
    cfn = ctx.client("cloudformation")
    sqs = ctx.client("sqs")
    stack_name = ctx.unique_name("sim2real-xsvc-qip-move-")
    stack_tags = [{"Key": "sim2real", "Value": CHECK}]

    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_template("First"), Tags=stack_tags)["StackId"]
    ctx.on_cleanup(lambda: _delete_stack(cfn, stack_id, _budget(ctx, 300)))
    created = _settle(cfn, stack_id, _budget(ctx, 300))["StackStatus"]
    assert created == "CREATE_COMPLETE", f"the stack must deploy; it ended {created!r}"

    def physical(logical: str) -> str:
        return cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId=logical)[
            "StackResourceDetail"]["PhysicalResourceId"]

    first_url, second_url = physical("First"), physical("Second")
    assert physical("Grant") == first_url, "the inline policy's physical id must be the first url"
    first_sids = _poll_sids(sqs, first_url, [_SID])
    assert first_sids == [_SID], f"the first queue's Policy Sids read {first_sids!r}"
    assert _sids(sqs, second_url) == [], "the second queue must hold no policy before the update"

    cs_id = cfn.create_change_set(
        StackName=stack_id, ChangeSetName=ctx.unique_name("sim2real-move-"),
        TemplateBody=_template("Second"), ChangeSetType="UPDATE")["Id"]
    cs = _change_set_ready(cfn, cs_id, _budget(ctx, 120))
    assert cs["Status"] == "CREATE_COMPLETE", f"the change set ended {cs['Status']!r}"
    changes = [c["ResourceChange"] for c in cs["Changes"]]
    assert [(c["LogicalResourceId"], c["Action"], c.get("Replacement")) for c in changes] == [
        ("Grant", "Modify", "True")], (
        f"only the inline policy should change, by replacement; the change set lists "
        f"{[(c['LogicalResourceId'], c['Action'], c.get('Replacement')) for c in changes]!r}")
    targets = [(d["Target"]["Attribute"], d["Target"].get("Name"),
                d["Target"].get("RequiresRecreation")) for d in changes[0]["Details"]]
    assert ("Properties", "Queue", "Always") in targets, (
        f"the Queue property must be marked as always requiring recreation; details {targets!r}")

    cfn.execute_change_set(ChangeSetName=cs_id)
    updated = _settle(cfn, stack_id, _budget(ctx, 300))
    assert updated["StackStatus"] == "UPDATE_COMPLETE", (
        f"the update must complete; it ended {updated['StackStatus']!r}")

    assert physical("Grant") == second_url, "the replaced policy's physical id must be the second url"
    outputs = {o["OutputKey"]: o["OutputValue"] for o in updated.get("Outputs", [])}
    assert outputs.get("GrantRef") == second_url, (
        f"Ref of the replaced policy must be the second queue's url; outputs {sorted(outputs)!r}")
    moved = _poll_sids(sqs, second_url, [_SID])
    assert moved == [_SID], f"the second queue's Policy Sids read {moved!r} after the update"
    left_behind = _poll_sids(sqs, first_url, [])
    assert left_behind == [], (
        f"replacement must remove the old policy from the first queue; it still holds {left_behind!r}")

    _delete_stack(cfn, stack_id, _budget(ctx, 300))
    for label, url in (("first", first_url), ("second", second_url)):
        got = _refusal_within(
            lambda u=url: sqs.get_queue_attributes(QueueUrl=u, AttributeNames=["QueueArn"]))
        assert got == ("AWS.SimpleQueueService.NonExistentQueue",
                       "The specified queue does not exist."), (
            f"the {label} stack queue after the stack delete answered {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
