"""cfn-s3-access-point-adding-vpc-configuration-replaces-it-under-a-new-name."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-s3-access-point-adding-vpc-configuration-replaces-it-under-a-new-name"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2", "s3", "s3control"]

_STILL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED", "UPDATE_COMPLETE",
    "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED", "UPDATE_FAILED",
})


def _stack_body(bucket: str, run_tag: str, in_vpc: bool) -> str:
    gate = {"Bucket": {"Ref": "Data"}}
    if in_vpc:
        gate["VpcConfiguration"] = {"VpcId": {"Ref": "Net"}}
    return json.dumps({
        "Resources": {
            "Data": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": bucket}},
            "Net": {
                "Type": "AWS::EC2::VPC",
                "Properties": {"CidrBlock": "10.42.0.0/16",
                               "Tags": [{"Key": "sim2real", "Value": run_tag}]},
            },
            "Gate": {"Type": "AWS::S3::AccessPoint", "Properties": gate},
        },
        "Outputs": {"GateName": {"Value": {"Ref": "Gate"}}},
    })


def _quiet(cfn, stack: str, horizon_s: float = 420.0) -> dict:
    """DescribeStacks once the stack is no longer in progress; raises past the horizon."""
    until = time.monotonic() + horizon_s
    while True:
        stack_row = cfn.describe_stacks(StackName=stack)["Stacks"][0]
        if stack_row["StackStatus"] in _STILL:
            return stack_row
        if time.monotonic() > until:
            raise AssertionError(f"{stack} still {stack_row['StackStatus']!r} after {horizon_s:.0f}s")
        time.sleep(4)


def _gate_name(stack_row: dict) -> str:
    return {o["OutputKey"]: o["OutputValue"] for o in stack_row.get("Outputs", [])}["GateName"]


def _delete(cfn, stack: str) -> None:
    cfn.delete_stack(StackName=stack)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 180})


def _no_such(fn) -> tuple:
    """(code, message) of what ``fn`` raises; an answer instead of an error fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the read to be refused, it returned {got!r}")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Adding VpcConfiguration to a deployed access point is a create-only change: the change set
    marks it for replacement, and executing it yields a VPC-origin access point under a new name
    while the Internet-origin one is deleted.
    """
    cfn = ctx.client("cloudformation")
    s3control = ctx.client("s3control")
    ec2 = ctx.client("ec2")
    bucket = ctx.unique_name("sim2real-xsvc-apvpc-")
    stack = ctx.unique_name("sim2real-xsvc-apvpc-")

    cfn.create_stack(StackName=stack, TemplateBody=_stack_body(bucket, CHECK, False),
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _delete(cfn, stack))
    row = _quiet(cfn, stack)
    assert row["StackStatus"] == "CREATE_COMPLETE", f"first deploy settled as {row['StackStatus']!r}"
    first = _gate_name(row)
    before = s3control.get_access_point(AccountId=ctx.account, Name=first)
    assert (before["Bucket"], before["NetworkOrigin"], before.get("VpcConfiguration")) == (
        bucket, "Internet", None), (
        f"first access point read back as bucket {before['Bucket']!r}, origin "
        f"{before['NetworkOrigin']!r}, vpc {before.get('VpcConfiguration')!r}")

    change = ctx.unique_name("sim2real-apvpc-cs-")
    cfn.create_change_set(StackName=stack, ChangeSetName=change, ChangeSetType="UPDATE",
                          TemplateBody=_stack_body(bucket, CHECK, True))
    cfn.get_waiter("change_set_create_complete").wait(
        StackName=stack, ChangeSetName=change, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    plan = cfn.describe_change_set(StackName=stack, ChangeSetName=change)
    changes = [c["ResourceChange"] for c in plan["Changes"]]
    shape = [(c["LogicalResourceId"], c["Action"], c.get("Replacement")) for c in changes]
    assert shape == [("Gate", "Modify", "True")], f"the change set planned {shape!r}"
    details = [(d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
               for d in changes[0]["Details"]]
    assert ("VpcConfiguration", "Always") in details, (
        f"the access point change's details were {details!r}; VpcConfiguration should always recreate")
    unchanged = s3control.get_access_point(AccountId=ctx.account, Name=first)
    assert unchanged["NetworkOrigin"] == "Internet", (
        f"an unexecuted change set already moved the access point to {unchanged['NetworkOrigin']!r}")

    cfn.execute_change_set(StackName=stack, ChangeSetName=change)
    row = _quiet(cfn, stack)
    assert row["StackStatus"] == "UPDATE_COMPLETE", f"the update settled as {row['StackStatus']!r}"
    second = _gate_name(row)
    assert second != first, f"replacement kept the access point name {second!r}"
    vpc_id = cfn.describe_stack_resource(
        StackName=stack, LogicalResourceId="Net")["StackResourceDetail"]["PhysicalResourceId"]
    vpcs = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"]
    assert [v["CidrBlock"] for v in vpcs] == ["10.42.0.0/16"], f"the stack's VPC reads back as {vpcs!r}"
    after = s3control.get_access_point(AccountId=ctx.account, Name=second)
    got = (after["Bucket"], after["NetworkOrigin"], after.get("VpcConfiguration", {}).get("VpcId"))
    assert got == (bucket, "VPC", vpc_id), (
        f"replacement access point read back as (bucket, origin, vpc) {got!r}; the VPC id "
        f"{'matches' if got[2] == vpc_id else 'differs from'} the stack's VPC")
    gone = _no_such(lambda: s3control.get_access_point(AccountId=ctx.account, Name=first))
    assert gone == ("NoSuchAccessPoint", "The specified accesspoint does not exist"), (
        f"the replaced access point still answers: {gone!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
