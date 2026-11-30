"""deploy-s3-access-point-carries-stack-system-tags-and-writes-through-to-its-bucket."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-s3-access-point-carries-stack-system-tags-and-writes-through-to-its-bucket"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3", "s3control"]


def _template(bucket: str, point: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Store": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": bucket}},
            "Door": {
                "Type": "AWS::S3::AccessPoint",
                "Properties": {
                    "Bucket": {"Ref": "Store"},
                    "Name": point,
                    "Tags": [{"Key": "team", "Value": "ledger"}],
                },
            },
        },
        "Outputs": {"DoorArn": {"Value": {"Fn::GetAtt": ["Door", "Arn"]}}},
    })


def _settle(cf, stack_id: str, goal: str, budget_s: float = 600.0) -> str:
    """Poll the stack until no *_IN_PROGRESS status remains; fail unless it lands on ``goal``."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            assert status == goal, f"stack settled on {status!r}, expected {goal!r}"
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s}s")
        time.sleep(3)


def _remove_stack(cf, stack_id: str) -> None:
    """Delete the stack by id and wait for DELETE_COMPLETE; anything else raises."""
    cf.delete_stack(StackName=stack_id)
    _settle(cf, stack_id, "DELETE_COMPLETE")


def _drain(s3, bucket: str) -> None:
    """Delete every object version and marker in ``bucket``; a missing bucket is already empty."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                      for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if doomed:
                left = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed}).get("Errors")
                if left:
                    raise RuntimeError(f"{len(left)} object(s) survived DeleteObjects: {left[:2]!r}")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


def _tag_map(s3c, account: str, arn: str) -> dict:
    listed = s3c.list_tags_for_resource(AccountId=account, ResourceArn=arn)["Tags"]
    return {t["Key"]: t["Value"] for t in listed}


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation",
      "concern:data-plane", "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A stack-made S3 access point carries CloudFormation's aws:cloudformation:* system tags
    beside its own, and an object written through its ARN lands in the bucket it fronts.
    """
    cf = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    s3c = ctx.client("s3control")
    stack = ctx.unique_name("sim2real-xsvc-apsys")
    bucket = ctx.unique_name("sim2real-xsvc-apsys-b")
    point = ctx.unique_name("sim2real-apsys")

    stack_id = cf.create_stack(
        StackName=stack, TemplateBody=_template(bucket, point),
        Tags=[{"Key": "sim2real", "Value": stack}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove_stack(cf, sid))
    ctx.on_cleanup(lambda b=bucket: _drain(s3, b))
    _settle(cf, stack_id, "CREATE_COMPLETE")

    outputs = {o["OutputKey"]: o["OutputValue"]
               for o in cf.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"]}
    seen = s3c.get_access_point(AccountId=ctx.account, Name=point)
    assert seen["Bucket"] == bucket, f"access point fronts {seen['Bucket']!r}, expected {bucket!r}"
    arn = seen["AccessPointArn"]
    assert outputs["DoorArn"] == arn, "GetAtt Arn differs from the ARN S3 Control reports"

    got = _tag_map(s3c, ctx.account, arn)
    want = {
        "aws:cloudformation:stack-name": stack,
        "aws:cloudformation:stack-id": stack_id,
        "aws:cloudformation:logical-id": "Door",
        "team": "ledger",
    }
    wrong = {k: got.get(k) for k, v in want.items() if got.get(k) != v}
    assert not wrong, f"access point tags differ from {sorted(want)}: got {wrong!r}"

    body = f"through {point}".encode()
    s3.put_object(Bucket=arn, Key="via-door.txt", Body=body)
    direct = s3.get_object(Bucket=bucket, Key="via-door.txt")["Body"].read()
    assert direct == body, f"bucket read returned {direct!r}, expected the {len(body)} bytes written"

    _drain(s3, bucket)
    _remove_stack(cf, stack_id)
    gone = _refusal(lambda: s3c.get_access_point(AccountId=ctx.account, Name=point))
    assert gone == ("NoSuchAccessPoint", "The specified accesspoint does not exist"), (
        f"after the stack delete GetAccessPoint answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
