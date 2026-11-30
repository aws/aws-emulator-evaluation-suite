"""deploy-stack-policy-denying-replace-rejects-queueinlinepolicy-queue-change."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-stack-policy-denying-replace-rejects-queueinlinepolicy-queue-change"
GROUP = "deploy"
SERVICES = ["cloudformation", "sqs"]

_ALLOW_ALL = {"Effect": "Allow", "Action": "Update:*", "Principal": "*", "Resource": "*"}
_GUARDED = {
    "Statement": [
        {"Effect": "Deny", "Action": "Update:Replace", "Principal": "*",
         "Resource": "LogicalResourceId/Grant"},
        _ALLOW_ALL,
    ]
}
_OPEN = {"Statement": [_ALLOW_ALL]}


def _template(target: str, sid: str) -> str:
    """Queues Alpha and Beta, with an inline policy on ``target`` carrying statement ``sid``."""
    grant = {
        "Sid": sid,
        "Effect": "Allow",
        "Principal": {"AWS": {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}},
        "Action": "sqs:ReceiveMessage",
        "Resource": {"Fn::Sub": "arn:${AWS::Partition}:sqs:${AWS::Region}:${AWS::AccountId}:*"},
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Alpha": {"Type": "AWS::SQS::Queue", "Properties": {}},
            "Beta": {"Type": "AWS::SQS::Queue", "Properties": {}},
            "Grant": {
                "Type": "AWS::SQS::QueueInlinePolicy",
                "Properties": {"Queue": {"Ref": target},
                               "PolicyDocument": {"Version": "2012-10-17", "Statement": [grant]}},
            },
        },
    })


def _wait_terminal(cfn, stack_id: str, budget_s: float) -> str:
    """Poll until the stack status is no longer *_IN_PROGRESS and return it."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _policy_sids(sqs, url: str) -> list:
    raw = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["Policy"]).get("Attributes", {}).get(
        "Policy")
    return [s.get("Sid") for s in json.loads(raw)["Statement"]] if raw else []


def _converge(sqs, url: str, want: list, budget_s: float = 60.0) -> list:
    """Re-read the queue's Sids until they match ``want`` or ``budget_s`` passes; return the last."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _policy_sids(sqs, url)
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(2)


def _remove(cfn, stack_id: str, budget_s: float) -> None:
    """Delete the stack, waiting for DELETE_COMPLETE; any other outcome raises."""
    cfn.delete_stack(StackName=stack_id)
    status = _wait_terminal(cfn, stack_id, budget_s)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _within(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 30))


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:deploy", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A stack policy denying Update:Replace on a QueueInlinePolicy permits a PolicyDocument edit but
    refuses retargeting its Queue, which is create-only: the update rolls back and the policy stays.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/protect-stack-resources.html
    """
    cfn = ctx.client("cloudformation")
    sqs = ctx.client("sqs")
    stack_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-qip-guard-"),
        TemplateBody=_template("Alpha", "First"),
        StackPolicyBody=json.dumps(_GUARDED),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda: _remove(cfn, stack_id, _within(ctx, 300)))
    status = _wait_terminal(cfn, stack_id, _within(ctx, 300))
    assert status == "CREATE_COMPLETE", f"the guarded stack must deploy; it ended {status!r}"

    def physical(logical: str) -> str:
        return cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId=logical)[
            "StackResourceDetail"]["PhysicalResourceId"]

    alpha, beta = physical("Alpha"), physical("Beta")

    # Legal neighbour: a PolicyDocument change updates in place, which the policy allows.
    cfn.update_stack(StackName=stack_id, TemplateBody=_template("Alpha", "Second"))
    status = _wait_terminal(cfn, stack_id, _within(ctx, 300))
    assert status == "UPDATE_COMPLETE", f"an in-place policy edit must be allowed; got {status!r}"
    sids = _converge(sqs, alpha, ["Second"])
    assert sids == ["Second"], f"Alpha's policy Sids after the in-place edit read {sids!r}"

    # The one broken thing: retargeting Queue needs Update:Replace, which the policy denies.
    cfn.update_stack(StackName=stack_id, TemplateBody=_template("Beta", "Second"))
    status = _wait_terminal(cfn, stack_id, _within(ctx, 300))
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"a denied replacement must roll the update back; the stack ended {status!r}")
    assert physical("Grant") == alpha, "after the refused update the policy must still be on Alpha"
    kept = _converge(sqs, alpha, ["Second"])
    assert kept == ["Second"], f"Alpha's policy must survive the refused update; Sids {kept!r}"
    # Beta's absence is made meaningful by the restore below, which demands the policy on Beta.
    assert _policy_sids(sqs, beta) == [], "Beta must not receive a policy from the refused update"
    pages = cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id)
    failed = [e for page in pages for e in page["StackEvents"]
              if e["LogicalResourceId"] == "Grant" and e["ResourceStatus"] == "UPDATE_FAILED"]
    assert failed, "the inline policy must record an UPDATE_FAILED event for the refused update"
    reasons = [e.get("ResourceStatusReason") or "" for e in failed]
    assert any("stack policy" in r.lower() or "Update:Replace" in r for r in reasons), (
        f"the inline policy's failure must name the stack policy or Update:Replace; reasons {reasons!r}")

    # Restore: once the stack policy allows replacement, the identical update goes through.
    cfn.set_stack_policy(StackName=stack_id, StackPolicyBody=json.dumps(_OPEN))
    cfn.update_stack(StackName=stack_id, TemplateBody=_template("Beta", "Second"))
    status = _wait_terminal(cfn, stack_id, _within(ctx, 300))
    assert status == "UPDATE_COMPLETE", f"the same update under an open policy ended {status!r}"
    assert physical("Grant") == beta, "the replaced policy's physical id must be Beta's url"
    moved = _converge(sqs, beta, ["Second"])
    assert moved == ["Second"], f"Beta's policy Sids after the allowed replacement read {moved!r}"
    gone = _converge(sqs, alpha, [])
    assert gone == [], f"the replacement must strip Alpha's policy; it still holds {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
