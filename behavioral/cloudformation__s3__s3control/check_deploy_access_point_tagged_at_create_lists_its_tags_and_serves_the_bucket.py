"""deploy-access-point-tagged-at-create-lists-its-tags-and-serves-the-bucket."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-access-point-tagged-at-create-lists-its-tags-and-serves-the-bucket"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3", "s3control"]

_AP = "TaggedPoint"
_DECLARED = {"cost-center": "storage-42", "tier": "gold"}
_PAYLOAD = b"written through the access point\n"


def _stack_template(bucket: str, point: str) -> str:
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "Store": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": bucket}},
                _AP: {
                    "Type": "AWS::S3::AccessPoint",
                    "Properties": {
                        "Bucket": {"Ref": "Store"},
                        "Name": point,
                        "Tags": [{"Key": k, "Value": v} for k, v in sorted(_DECLARED.items())],
                    },
                },
            },
            "Outputs": {"PointArn": {"Value": {"Fn::GetAtt": [_AP, "Arn"]}}},
        }
    )


def _wait_create(cfn, stack_id: str, limit_s: float = 420.0) -> dict:
    """Poll the stack until no operation is in progress; return its description."""
    stop = time.monotonic() + limit_s
    stack = None
    while time.monotonic() < stop:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        time.sleep(4)
    raise AssertionError(f"stack still busy after {limit_s}s: {stack and stack['StackStatus']!r}")


def _delete_stack(cfn, stack_id: str) -> None:
    """Delete the stack and block until DELETE_COMPLETE; a failed delete raises."""
    cfn.delete_stack(StackName=stack_id)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 200}
    )


def _empty(s3, bucket: str) -> None:
    """Delete every object version and delete marker in the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            out = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
            if out.get("Errors"):
                raise AssertionError(f"could not empty {bucket}: {out['Errors']!r}")


def _not_found(fn) -> tuple:
    """(code, message) of the refusal fn raises; a normal return fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the read to be refused, it returned {got!r}")


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:deploy",
    "concern:representation",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """Tags declared on an AWS::S3::AccessPoint are on it from creation, beside the stack's own
    tags, and an object written through the access point is the bucket's object byte for byte.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    s3c = ctx.client("s3control")
    bucket = ctx.unique_name("sim2real-xsvc-aptag-")
    point = ctx.unique_name("sim2real-xsvc-aptag-")
    stack_name = ctx.unique_name("sim2real-xsvc-aptag-")
    stack_tags = {"sim2real": CHECK}

    made = cfn.create_stack(
        StackName=stack_name,
        TemplateBody=_stack_template(bucket, point),
        Tags=[{"Key": k, "Value": v} for k, v in stack_tags.items()],
    )
    stack_id = made["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _delete_stack(cfn, sid))
    stack = _wait_create(cfn, stack_id)
    assert stack["StackStatus"] == "CREATE_COMPLETE", f"stack ended {stack['StackStatus']!r}"

    outputs = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}
    arn = outputs.get("PointArn")
    want_arn = f"arn:aws:s3:{ctx.region}:{ctx.account}:accesspoint/{point}"
    assert arn == want_arn, f"GetAtt Arn gave {arn!r}, expected the access point ARN for {point!r}"
    physical = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId=_AP)
    phys_id = physical["StackResourceDetail"]["PhysicalResourceId"]
    assert phys_id == point, f"access point physical id is {phys_id!r}, expected its name {point!r}"

    # The owning service sees the access point on the declared bucket, carrying every tag.
    described = s3c.get_access_point(AccountId=ctx.account, Name=point)
    assert described["Bucket"] == bucket, f"access point fronts {described['Bucket']!r}, not {bucket!r}"
    listed = s3c.list_tags_for_resource(AccountId=ctx.account, ResourceArn=arn)["Tags"]
    got = {t["Key"]: t["Value"] for t in listed}
    want = {
        **_DECLARED,
        **stack_tags,
        "aws:cloudformation:stack-name": stack_name,
        "aws:cloudformation:stack-id": stack_id,
        "aws:cloudformation:logical-id": _AP,
    }
    assert got == want, f"access point tags: expected {want!r}, got {got!r}"

    # Data plane: a write through the access point is the bucket's object.
    key = "through/point.txt"
    s3.put_object(Bucket=arn, Key=key, Body=_PAYLOAD)
    ctx.on_cleanup(lambda b=bucket: _empty(s3, b))
    direct = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert direct == _PAYLOAD, f"bucket read of the access point write gave {direct!r}"
    via = s3.list_objects_v2(Bucket=arn, Prefix="through/")
    keys = [o["Key"] for o in via.get("Contents", [])]
    assert keys == [key], f"listing through the access point gave {keys!r}, expected [{key!r}]"

    missing = _not_found(lambda: s3.get_object(Bucket=arn, Key="through/absent.txt"))
    assert missing == ("NoSuchKey", "The specified key does not exist."), (
        f"an absent key through the access point gave {missing!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
