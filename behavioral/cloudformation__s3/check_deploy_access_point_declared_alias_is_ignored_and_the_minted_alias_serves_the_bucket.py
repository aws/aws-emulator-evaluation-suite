"""deploy-access-point-declared-alias-is-ignored-and-the-minted-alias-serves-the-bucket."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-access-point-declared-alias-is-ignored-and-the-minted-alias-serves-the-bucket"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_SETTLED = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED"}
_ALIAS_SUFFIX = "-s3alias"
_NOT_AN_ALIAS = ("InvalidAccessPointAlias", "The specified access point alias is not valid ")


def _stack_body(bucket: str, point: str, alias: str) -> str:
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "Store": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": bucket}},
                "Entry": {
                    "Type": "AWS::S3::AccessPoint",
                    "Properties": {"Bucket": {"Ref": "Store"}, "Name": point, "Alias": alias},
                },
            },
            "Outputs": {"EntryAlias": {"Value": {"Fn::GetAtt": ["Entry", "Alias"]}}},
        }
    )


def _settle(cfn, stack: str) -> dict:
    """Poll until the stack leaves its in-progress states; return the stack description."""
    give_up = time.monotonic() + 420
    seen = None
    while time.monotonic() < give_up:
        seen = cfn.describe_stacks(StackName=stack)["Stacks"][0]
        if seen["StackStatus"] in _SETTLED:
            return seen
        time.sleep(2)
    raise AssertionError(f"stack never settled; last status {seen and seen['StackStatus']!r}")


def _remove_stack(cfn, stack: str) -> None:
    cfn.delete_stack(StackName=stack)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _purge_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker so the stack can remove the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
            ]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError raised by fn; success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"call was expected to be refused but returned {out!r}")


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:deploy",
    "concern:negative-classes",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """An access point's Alias is chosen by S3: a value the template declares is ignored, GetAtt
    returns the minted alias, objects written through it land in the bucket, and S3 refuses the
    declared name as an invalid access point alias.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-apal-")
    point = ctx.unique_name("sim2real-apal-")
    stack = ctx.unique_name("sim2real-xsvc-apal-")
    declared = f"{point}-declaredbytemplate{_ALIAS_SUFFIX}"
    cfn.create_stack(
        StackName=stack,
        TemplateBody=_stack_body(bucket, point, declared),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_stack(cfn, stack))
    ctx.on_cleanup(lambda: _purge_bucket(s3, bucket))

    desc = _settle(cfn, stack)
    assert desc["StackStatus"] == "CREATE_COMPLETE", (
        f"stack declaring Alias: expected CREATE_COMPLETE, got {desc['StackStatus']!r}"
    )
    outs = {o["OutputKey"]: o["OutputValue"] for o in desc.get("Outputs", [])}
    minted = outs.get("EntryAlias", "")
    assert minted.endswith(_ALIAS_SUFFIX), (
        f"GetAtt Alias should end {_ALIAS_SUFFIX!r}, got {minted!r}"
    )
    assert minted not in (declared, bucket, point), (
        f"GetAtt Alias should be a name S3 minted, not the declared alias, bucket or point name; "
        f"got {minted!r}"
    )

    payload = f"written through the minted alias of {point}".encode()
    s3.put_object(Bucket=minted, Key="via-alias.txt", Body=payload)
    direct = s3.get_object(Bucket=bucket, Key="via-alias.txt")["Body"].read()
    assert direct == payload, f"object written through the alias read back {direct!r}"
    listed = [o["Key"] for o in s3.list_objects_v2(Bucket=minted).get("Contents", [])]
    assert listed == ["via-alias.txt"], f"listing through the minted alias returned {listed!r}"

    got = _refusal(lambda: s3.list_objects_v2(Bucket=declared))
    assert got == _NOT_AN_ALIAS, (
        f"the declared alias must not resolve to an access point {_NOT_AN_ALIAS!r}, got {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
