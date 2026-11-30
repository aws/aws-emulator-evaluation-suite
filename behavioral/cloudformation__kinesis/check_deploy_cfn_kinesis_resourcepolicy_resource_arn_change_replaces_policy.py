"""deploy-cfn-kinesis-resourcepolicy-resource-arn-change-replaces-policy."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-kinesis-resourcepolicy-resource-arn-change-replaces-policy"
GROUP = "deploy"
SERVICES = ["cloudformation", "kinesis"]

_SID = "OwnAccountSummary"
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


def _change_set_ready(cfn, stack_id, change_set, budget_s=180.0):
    """Poll DescribeChangeSet until CREATE_COMPLETE; return its Changes, raise on any other end."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = cfn.describe_change_set(StackName=stack_id, ChangeSetName=change_set)
        if desc["Status"] == "CREATE_COMPLETE":
            return desc["Changes"]
        if desc["Status"] not in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
            raise AssertionError(f"change set ended {desc['Status']!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {desc['Status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _template(names, target):
    """Two one-shard streams and a resource policy attached to the stream named ``target``."""
    resources = {
        logical: {"Type": "AWS::Kinesis::Stream",
                  "Properties": {"Name": names[logical], "ShardCount": 1}}
        for logical in ("First", "Second")
    }
    resources["Policy"] = {
        "Type": "AWS::Kinesis::ResourcePolicy",
        "Properties": {
            "ResourceArn": {"Fn::GetAtt": [target, "Arn"]},
            "ResourcePolicy": {
                "Version": "2012-10-17",
                "Statement": [{
                    "Sid": _SID,
                    "Effect": "Allow",
                    "Principal": {"AWS": {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}},
                    "Action": "kinesis:DescribeStreamSummary",
                    "Resource": {"Fn::GetAtt": [target, "Arn"]},
                }],
            },
        },
    }
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources})


def _sids(kinesis, arn):
    """Statement Sids of the policy GetResourcePolicy returns for ``arn`` ([] for none)."""
    doc = json.loads(kinesis.get_resource_policy(ResourceARN=arn)["Policy"])
    return [s.get("Sid") for s in doc.get("Statement", [])]


def _stream_lookup_after_delete(kinesis, name, budget_s=120.0):
    """``(code, message)`` DescribeStreamSummary answers once the stream has left DELETING."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = kinesis.describe_stream_summary(
                StreamName=name)["StreamDescriptionSummary"]["StreamStatus"]
        except ClientError as exc:
            return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
        if status != "DELETING" or time.monotonic() > deadline:
            raise AssertionError(f"stream still readable as {status!r} after the stack delete")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Pointing an AWS::Kinesis::ResourcePolicy's ResourceArn at another stream is a replacement:
    the change set says so, the policy moves to the new stream and leaves the old one empty.
    """
    cfn = ctx.client("cloudformation")
    kinesis = ctx.client("kinesis")
    names = {"First": ctx.unique_name("sim2real-rpr-a-"),
             "Second": ctx.unique_name("sim2real-rpr-b-")}
    stack_name = ctx.unique_name("sim2real-rpr-stack-")

    stack_id = cfn.create_stack(StackName=stack_name, TemplateBody=_template(names, "First"),
                                Tags=[{"Key": "sim2real", "Value": stack_name}])["StackId"]
    ctx.on_cleanup(lambda: _tear_down_stack(cfn, stack_id))
    status = _settle(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}"

    arns = {k: kinesis.describe_stream_summary(StreamName=v)["StreamDescriptionSummary"]["StreamARN"]
            for k, v in names.items()}
    before = cfn.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Policy")["StackResourceDetail"]["PhysicalResourceId"]
    assert before == arns["First"], f"policy physical id {before!r} is not the first stream's ARN"
    held = (_sids(kinesis, arns["First"]), _sids(kinesis, arns["Second"]))
    assert held == ([_SID], []), f"policies (first, second) after create: {held!r}"

    change_set = ctx.unique_name("sim2real-rpr-move-")
    cfn.create_change_set(StackName=stack_id, ChangeSetName=change_set,
                          TemplateBody=_template(names, "Second"), ChangeSetType="UPDATE")
    changes = _change_set_ready(cfn, stack_id, change_set)
    planned = [(c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"],
                c["ResourceChange"].get("Replacement"))
               for c in changes if c["Type"] == "Resource"]
    assert planned == [("Policy", "Modify", "True")], f"change set planned {planned!r}"

    cfn.execute_change_set(StackName=stack_id, ChangeSetName=change_set)
    status = _settle(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", f"stack update ended {status!r}"
    after = cfn.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Policy")["StackResourceDetail"]["PhysicalResourceId"]
    assert after == arns["Second"], f"policy physical id {after!r} is not the second stream's ARN"
    moved = (_sids(kinesis, arns["First"]), _sids(kinesis, arns["Second"]))
    assert moved == ([], [_SID]), f"policies (first, second) after the replacement: {moved!r}"

    _tear_down_stack(cfn, stack_id)
    for name in names.values():
        got = _stream_lookup_after_delete(kinesis, name)
        want = ("ResourceNotFoundException", f"Stream {name} under account {ctx.account} not found.")
        assert got == want, f"after the stack delete: expected {want!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
