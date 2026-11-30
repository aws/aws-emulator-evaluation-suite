"""deploy-s3-access-point-declared-network-origin-vpc-is-ignored-and-serves-from-the-internet."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-s3-access-point-declared-network-origin-vpc-is-ignored-and-serves-from-the-internet"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_MARK = [{"Key": "sim2real", "Value": CHECK}]


def _wipe_bucket(s3, bucket: str) -> None:
    """Remove every object version and delete marker, then the bucket; only NoSuchBucket is gone."""
    try:
        pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
        for page in pages:
            doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                      for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_stack(cf, stack_id: str) -> None:
    """Delete the stack and wait for DELETE_COMPLETE; a failed or slow delete raises."""
    cf.delete_stack(StackName=stack_id)
    cf.get_waiter("stack_delete_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _settled_refusal(call, code: str, attempts: int = 10) -> tuple:
    """Poll ``call`` until it is refused with ``code``; return the last ``(code, message)`` seen."""
    seen: tuple = ("succeeded", "")
    for attempt in range(attempts):
        try:
            call()
            seen = ("succeeded", "")
        except ClientError as exc:
            seen = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            if seen[0] == code:
                return seen
        time.sleep(min(2 ** attempt, 30))
    return seen


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:deploy", "dp:api", "plane:data")
def run(ctx) -> None:
    """NetworkOrigin is read-only on AWS::S3::AccessPoint: a template declaring VPC with no
    VpcConfiguration deploys an Internet access point, which GetAtt reports and which serves the
    bucket's objects to a caller outside any VPC until its stack is deleted.
    """
    cf = ctx.client("cloudformation")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-apno-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _wipe_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _MARK})
    body = f"served for {bucket} at {time.time_ns()}".encode()
    s3.put_object(Bucket=bucket, Key="doc/report.txt", Body=body)

    point = ctx.unique_name("sim2real-apno-")
    template = {
        "Resources": {"Point": {"Type": "AWS::S3::AccessPoint", "Properties": {
            "Bucket": bucket, "Name": point, "NetworkOrigin": "VPC"}}},
        "Outputs": {
            "Origin": {"Value": {"Fn::GetAtt": ["Point", "NetworkOrigin"]}},
            "PointArn": {"Value": {"Fn::GetAtt": ["Point", "Arn"]}},
        },
    }
    stack_id = cf.create_stack(StackName=ctx.unique_name("sim2real-xsvc-apno-"), Tags=_MARK,
                               TemplateBody=json.dumps(template))["StackId"]
    ctx.on_cleanup(lambda: _drop_stack(cf, stack_id))
    cf.get_waiter("stack_create_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    outputs = {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}
    assert outputs["Origin"] == "Internet", (
        f"GetAtt NetworkOrigin with no VpcConfiguration: expected 'Internet', got {outputs['Origin']!r}")
    point_arn = outputs["PointArn"]
    expected_arn = f"arn:aws:s3:{ctx.region}:{ctx.account}:accesspoint/{point}"
    assert point_arn == expected_arn, "GetAtt Arn is not this account's access point named in the template"
    physical = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="Point")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert physical == point, f"the access point's physical id must be its Name, got {physical!r}"

    # A VPC-origin access point refuses callers outside its VPC; this one must serve them.
    fetched = s3.get_object(Bucket=point_arn, Key="doc/report.txt")["Body"].read()
    assert fetched == body, f"the access point served {fetched!r}, the bucket holds {body!r}"
    listed = [o["Key"] for o in s3.list_objects_v2(Bucket=point_arn).get("Contents", [])]
    assert listed == ["doc/report.txt"], f"listing through the access point: {listed!r}"

    _drop_stack(cf, stack_id)
    after = _settled_refusal(lambda: s3.get_object(Bucket=point_arn, Key="doc/report.txt"),
                            "NoSuchAccessPoint")
    assert after == ("NoSuchAccessPoint", "The specified accesspoint does not exist"), (
        f"reading through the deleted access point: {after!r}")
    still = s3.get_object(Bucket=bucket, Key="doc/report.txt")["Body"].read()
    assert still == body, "deleting the access point stack must leave the bucket's object intact"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
