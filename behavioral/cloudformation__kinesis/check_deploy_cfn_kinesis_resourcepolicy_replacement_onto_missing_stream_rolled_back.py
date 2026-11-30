"""deploy-cfn-kinesis-resourcepolicy-replacement-onto-missing-stream-rolled-back."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-kinesis-resourcepolicy-replacement-onto-missing-stream-rolled-back"
GROUP = "deploy"
SERVICES = ["cloudformation", "kinesis"]

_SID = "OwnAccountListShards"
_STACK_BUDGET_S = 600.0


def _settle(cfn, stack_id, budget_s=_STACK_BUDGET_S):
    """Poll DescribeStacks until the status leaves every *_IN_PROGRESS state; return it."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _tear_down_stack(cfn, stack_id):
    """Delete the stack once it is settled; raise unless it reaches DELETE_COMPLETE."""
    if _settle(cfn, stack_id) == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack_id)
    final = _settle(cfn, stack_id)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _template(names, target_arn):
    """Two one-shard streams and a resource policy on ``target_arn``."""
    resources = {
        logical: {"Type": "AWS::Kinesis::Stream",
                  "Properties": {"Name": names[logical], "ShardCount": 1}}
        for logical in ("Home", "Spare")
    }
    resources["Grant"] = {
        "Type": "AWS::Kinesis::ResourcePolicy",
        "Properties": {
            "ResourceArn": target_arn,
            "ResourcePolicy": {
                "Version": "2012-10-17",
                "Statement": [{
                    "Sid": _SID,
                    "Effect": "Allow",
                    "Principal": {"AWS": {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}},
                    "Action": "kinesis:ListShards",
                    "Resource": target_arn,
                }],
            },
        },
    }
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources})


def _sids(kinesis, arn):
    """Statement Sids of the policy GetResourcePolicy returns for ``arn`` ([] for none)."""
    doc = json.loads(kinesis.get_resource_policy(ResourceARN=arn)["Policy"])
    return [s.get("Sid") for s in doc.get("Statement", [])]


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises naming the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _grant_id(cfn, stack_id):
    return cfn.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Grant")["StackResourceDetail"]["PhysicalResourceId"]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Moving an AWS::Kinesis::ResourcePolicy onto a stream that does not exist rolls the update
    back and keeps the policy on its stream; the same move onto an existing stream completes.
    """
    cfn = ctx.client("cloudformation")
    kinesis = ctx.client("kinesis")
    names = {"Home": ctx.unique_name("sim2real-rpm-home-"),
             "Spare": ctx.unique_name("sim2real-rpm-spare-")}
    missing = ctx.unique_name("sim2real-rpm-absent-")
    stack_name = ctx.unique_name("sim2real-rpm-stack-")
    home = {"Fn::GetAtt": ["Home", "Arn"]}

    stack_id = cfn.create_stack(StackName=stack_name, TemplateBody=_template(names, home),
                                Tags=[{"Key": "sim2real", "Value": stack_name}])["StackId"]
    ctx.on_cleanup(lambda: _tear_down_stack(cfn, stack_id))
    status = _settle(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}"
    arns = {k: kinesis.describe_stream_summary(StreamName=v)["StreamDescriptionSummary"]["StreamARN"]
            for k, v in names.items()}
    assert _grant_id(cfn, stack_id) == arns["Home"], "the policy is not attached to its stream"
    assert _sids(kinesis, arns["Home"]) == [_SID], "the policy is not readable on its stream"

    # Break one thing: the ResourceArn names a stream of this account that was never created.
    absent_arn = arns["Home"].rsplit("/", 1)[0] + "/" + missing
    cfn.update_stack(StackName=stack_id, TemplateBody=_template(names, absent_arn))
    status = _settle(cfn, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"update onto a missing stream ended {status!r}"
    kept = (_grant_id(cfn, stack_id), _sids(kinesis, arns["Home"]), _sids(kinesis, arns["Spare"]))
    assert kept == (arns["Home"], [_SID], []), f"after the rollback (physical id, home, spare) {kept!r}"
    got = _refusal(lambda: kinesis.describe_stream_summary(StreamName=missing))
    want = ("ResourceNotFoundException", f"Stream {missing} under account {ctx.account} not found.")
    assert got == want, f"the missing stream: expected {want!r}, got {got!r}"

    # The legal neighbour: the same move onto a stream that exists.
    cfn.update_stack(StackName=stack_id, TemplateBody=_template(names, {"Fn::GetAtt": ["Spare", "Arn"]}))
    status = _settle(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", f"update onto an existing stream ended {status!r}"
    moved = (_grant_id(cfn, stack_id), _sids(kinesis, arns["Home"]), _sids(kinesis, arns["Spare"]))
    assert moved == (arns["Spare"], [], [_SID]), f"after the move (physical id, home, spare) {moved!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
