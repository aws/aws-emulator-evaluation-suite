"""deploy-access-point-alias-serves-objects-as-a-bucket-name."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-access-point-alias-serves-objects-as-a-bucket-name"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_MARK = [{"Key": "sim2real", "Value": CHECK}]
# The AWS::S3::AccessPoint schema's pattern for Alias, with its 3..63 length bounds.
_ALIAS_SHAPE = re.compile(r"^[a-z0-9]([a-z0-9\-]*[a-z0-9])?$")


def _template(bucket: str, point: str) -> str:
    return json.dumps({
        "Resources": {
            "Shelf": {"Type": "AWS::S3::Bucket",
                      "Properties": {"BucketName": bucket, "Tags": _MARK}},
            "Door": {"Type": "AWS::S3::AccessPoint",
                     "Properties": {"Bucket": {"Ref": "Shelf"}, "Name": point}},
        },
        "Outputs": {
            "DoorAlias": {"Value": {"Fn::GetAtt": ["Door", "Alias"]}},
            "DoorArn": {"Value": {"Fn::GetAtt": ["Door", "Arn"]}},
        },
    })


def _stack_settles(cfn, stack: str, ceiling_s: float = 360.0) -> dict:
    stop = time.monotonic() + ceiling_s
    while True:
        desc = cfn.describe_stacks(StackName=stack)["Stacks"][0]
        if not desc["StackStatus"].endswith("IN_PROGRESS"):
            return desc
        if time.monotonic() > stop:
            raise AssertionError(f"stack still {desc['StackStatus']!r} after {ceiling_s}s")
        time.sleep(4)


def _delete_stack(cfn, stack: str) -> None:
    cfn.delete_stack(StackName=stack)
    end = _stack_settles(cfn, stack, ceiling_s=480.0)["StackStatus"]
    if end != "DELETE_COMPLETE":
        raise RuntimeError(f"stack {stack} delete ended {end!r}")


def _purge(s3, bucket: str) -> None:
    """Remove every object version and delete marker so the stack can delete the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                      for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A CloudFormation access point's Alias attribute is a bucket-name-shaped handle: an object
    written through the alias lands in the underlying bucket, and one written to the bucket is
    listed and read back through the alias.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-apal-")
    point = ctx.unique_name("sim2real-apal-")

    stack = cfn.create_stack(StackName=ctx.unique_name("sim2real-xsvc-apal-"),
                             TemplateBody=_template(bucket, point), Tags=_MARK)["StackId"]
    ctx.on_cleanup(lambda: _delete_stack(cfn, stack))
    ctx.on_cleanup(lambda: _purge(s3, bucket))
    desc = _stack_settles(cfn, stack)
    assert desc["StackStatus"] == "CREATE_COMPLETE", f"stack ended {desc['StackStatus']!r}"
    outputs = {o["OutputKey"]: o["OutputValue"] for o in desc.get("Outputs", [])}
    alias = outputs.get("DoorAlias", "")
    arn = outputs.get("DoorArn", "")

    assert _ALIAS_SHAPE.match(alias) and 3 <= len(alias) <= 63, (
        f"Alias {alias!r} breaks the schema pattern or its 3..63 length"
    )
    assert alias.endswith("-s3alias"), f"Alias {alias!r} lacks the -s3alias suffix"
    assert alias != point and alias != bucket, "Alias repeats the access point or bucket name"
    assert arn.endswith(f":s3:{ctx.region}:{ctx.account}:accesspoint/{point}"), (
        f"Arn ends {arn.rsplit(':', 3)[-3:]!r}, not this region/account and access point name"
    )

    inbound = b"written through the access point alias\n"
    s3.put_object(Bucket=alias, Key="via-alias.txt", Body=inbound)
    landed = s3.get_object(Bucket=bucket, Key="via-alias.txt")["Body"].read()
    assert landed == inbound, f"bucket holds {landed!r} for the object put through the alias"

    direct = b"written straight to the bucket\n"
    s3.put_object(Bucket=bucket, Key="direct.txt", Body=direct)
    seen = sorted(o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=alias)
                  for o in page.get("Contents", []))
    assert seen == ["direct.txt", "via-alias.txt"], f"listing through the alias gave {seen!r}"
    echoed = s3.get_object(Bucket=alias, Key="direct.txt")["Body"].read()
    assert echoed == direct, f"alias read of the bucket's own object returned {echoed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
