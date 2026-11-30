"""deploy-access-point-network-origin-is-set-by-s3-from-its-vpc-configuration."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-access-point-network-origin-is-set-by-s3-from-its-vpc-configuration"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_DONE = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED"}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _template(bucket: str, open_point: str, fenced_point: str) -> str:
    """Two access points, each declaring the NetworkOrigin opposite to the one its shape implies."""
    label = [{"Key": "sim2real", "Value": CHECK}]
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "Vault": {
                    "Type": "AWS::S3::Bucket",
                    "Properties": {"BucketName": bucket, "Tags": label},
                },
                "Fence": {
                    "Type": "AWS::EC2::VPC",
                    "Properties": {"CidrBlock": "10.61.0.0/16", "Tags": label},
                },
                "OpenDoor": {
                    "Type": "AWS::S3::AccessPoint",
                    "Properties": {
                        "Bucket": {"Ref": "Vault"},
                        "Name": open_point,
                        "NetworkOrigin": "VPC",
                    },
                },
                "FencedDoor": {
                    "Type": "AWS::S3::AccessPoint",
                    "Properties": {
                        "Bucket": {"Ref": "Vault"},
                        "Name": fenced_point,
                        "VpcConfiguration": {"VpcId": {"Ref": "Fence"}},
                        "NetworkOrigin": "Internet",
                    },
                },
            },
            "Outputs": {
                "OpenOrigin": {"Value": {"Fn::GetAtt": ["OpenDoor", "NetworkOrigin"]}},
                "FencedOrigin": {"Value": {"Fn::GetAtt": ["FencedDoor", "NetworkOrigin"]}},
            },
        }
    )


def _wait_stack(cfn, stack: str, budget_s: float) -> dict:
    """Poll the stack until it reaches a terminal create status and return its description."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        last = cfn.describe_stacks(StackName=stack)["Stacks"][0]
        if last["StackStatus"] in _DONE:
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {last['StackStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _drop_stack(cfn, stack: str) -> None:
    cfn.delete_stack(StackName=stack)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _empty_bucket(s3, bucket: str) -> None:
    """Remove every object so the stack can delete the bucket; a bucket already gone is fine."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:deploy",
    "concern:representation",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """S3 sets an access point's NetworkOrigin from its VpcConfiguration (VPC with one, Internet
    without) and ignores a value the template declares; GetAtt and S3 Control agree on it.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-s3-accesspoint.html
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    s3c = ctx.client("s3control")

    bucket = ctx.unique_name("sim2real-xsvc-nor-")
    open_point = ctx.unique_name("sim2real-nor-open-")
    fenced_point = ctx.unique_name("sim2real-nor-vpc-")
    stack = ctx.unique_name("sim2real-xsvc-nor-")

    cfn.create_stack(
        StackName=stack,
        TemplateBody=_template(bucket, open_point, fenced_point),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_stack(cfn, stack))
    ctx.on_cleanup(lambda: _empty_bucket(s3, bucket))

    desc = _wait_stack(cfn, stack, max(60.0, _time_left(ctx) - 150))
    assert desc["StackStatus"] == "CREATE_COMPLETE", (
        f"stack declaring NetworkOrigin ended {desc['StackStatus']!r}, expected CREATE_COMPLETE"
    )
    outs = {o["OutputKey"]: o["OutputValue"] for o in desc.get("Outputs", [])}
    assert outs.get("OpenOrigin") == "Internet", (
        f"GetAtt NetworkOrigin of the point without VpcConfiguration: {outs.get('OpenOrigin')!r}"
    )
    assert outs.get("FencedOrigin") == "VPC", (
        f"GetAtt NetworkOrigin of the point with VpcConfiguration: {outs.get('FencedOrigin')!r}"
    )

    vpc_id = cfn.describe_stack_resource(StackName=stack, LogicalResourceId="Fence")[
        "StackResourceDetail"
    ]["PhysicalResourceId"]
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), (
        f"the stack's VPC has physical id {vpc_id!r}, not a VPC id"
    )
    open_ap = s3c.get_access_point(AccountId=ctx.account, Name=open_point)
    fenced_ap = s3c.get_access_point(AccountId=ctx.account, Name=fenced_point)
    assert open_ap["NetworkOrigin"] == "Internet", (
        f"S3 Control NetworkOrigin of the open point: {open_ap['NetworkOrigin']!r}"
    )
    assert "VpcConfiguration" not in open_ap, (
        f"the open point carries a VpcConfiguration: {open_ap.get('VpcConfiguration')!r}"
    )
    assert fenced_ap["NetworkOrigin"] == "VPC", (
        f"S3 Control NetworkOrigin of the VPC point: {fenced_ap['NetworkOrigin']!r}"
    )
    assert fenced_ap.get("VpcConfiguration", {}).get("VpcId") == vpc_id, (
        f"the VPC point is bound to {fenced_ap.get('VpcConfiguration')!r}, not the stack's VPC"
    )
    assert fenced_ap["Bucket"] == bucket and open_ap["Bucket"] == bucket, (
        f"access points serve {open_ap['Bucket']!r} and {fenced_ap['Bucket']!r}, not the stack bucket"
    )

    body = b"reached through an Internet-origin access point"
    s3.put_object(Bucket=open_ap["AccessPointArn"], Key="through-open-door.txt", Body=body)
    landed = s3.get_object(Bucket=bucket, Key="through-open-door.txt")["Body"].read()
    assert landed == body, f"object written through the open point read back {landed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
