"""deploy-access-point-getatt-arn-routes-object-writes-and-an-unknown-point-rejected."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-access-point-getatt-arn-routes-object-writes-and-an-unknown-point-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success is itself a failure."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _remove_stack(cfn, stack: str) -> None:
    """Delete the stack and block until CloudFormation reports it gone."""
    cfn.delete_stack(StackName=stack)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _purge_versions(s3, bucket: str) -> None:
    """Delete every object version and delete marker so the stack can remove the bucket."""
    try:
        pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
        for page in pages:
            doomed = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
            ]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _keys(s3, bucket: str) -> list[str]:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
    return sorted(o["Key"] for page in pages for o in page.get("Contents", []))


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:deploy",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """The access point ARN a stack exposes through Fn::GetAtt addresses its bucket: an object
    written through it is read back from the bucket, while the same ARN naming an access point
    that does not exist is refused and stores nothing.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    stack = ctx.unique_name("sim2real-xsvc-apstk-")
    bucket = ctx.unique_name("sim2real-xsvc-apbkt-")
    point = ctx.unique_name("sim2real-xsvc-ap-")

    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Store": {"Type": "AWS::S3::Bucket", "Properties": {
                "BucketName": bucket,
                "Tags": [{"Key": "sim2real", "Value": CHECK}],
            }},
            "Door": {"Type": "AWS::S3::AccessPoint", "Properties": {
                "Bucket": {"Ref": "Store"},
                "Name": point,
            }},
        },
        "Outputs": {"DoorArn": {"Value": {"Fn::GetAtt": ["Door", "Arn"]}}},
    }
    cfn.create_stack(
        StackName=stack, TemplateBody=json.dumps(template),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=stack: _remove_stack(cfn, name))
    cfn.get_waiter("stack_create_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 240}
    )
    ctx.on_cleanup(lambda name=bucket: _purge_versions(s3, name))

    described = cfn.describe_stacks(StackName=stack)["Stacks"][0]
    outputs = {o["OutputKey"]: o["OutputValue"] for o in described.get("Outputs", [])}
    arn = outputs.get("DoorArn")
    expected = re.compile(
        rf"^arn:[a-z-]+:s3:{re.escape(ctx.region)}:{ctx.account}:accesspoint/{re.escape(point)}$"
    )
    assert arn and expected.match(arn), (
        f"GetAtt Arn of the access point has the wrong shape: {arn!r}; expected "
        f"arn:<partition>:s3:<region>:<account>:accesspoint/<name>"
    )

    body = b"written through the access point\n"
    s3.put_object(Bucket=arn, Key="via-door.txt", Body=body)
    read = s3.get_object(Bucket=bucket, Key="via-door.txt")["Body"].read()
    assert read == body, f"the bucket returned {read!r} for the object written through the ARN"

    back = s3.get_object(Bucket=arn, Key="via-door.txt")["Body"].read()
    assert back == body, f"reading through the access point ARN returned {back!r}"

    ghost_name = point + "-absent"
    ghost = arn[: -len(point)] + ghost_name
    code, message = _refusal(
        lambda: s3.put_object(Bucket=ghost, Key="via-ghost.txt", Body=body)
    )
    assert (code, message) == ("NoSuchAccessPoint", "The specified accesspoint does not exist"), (
        f"a write through an access point that does not exist gave {(code, message)!r}"
    )

    stored = _keys(s3, bucket)
    assert stored == ["via-door.txt"], (
        f"the refused write must store nothing; the bucket holds {stored!r}"
    )

    s3.put_object(Bucket=arn, Key="via-ghost.txt", Body=body)
    stored = _keys(s3, bucket)
    assert stored == ["via-door.txt", "via-ghost.txt"], (
        f"the same write through the stack's access point must land; the bucket holds {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
