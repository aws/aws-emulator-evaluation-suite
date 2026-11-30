"""deploy-access-point-alias-of-longest-name-serves-bucket-objects."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'deploy-access-point-alias-of-longest-name-serves-bucket-objects'
GROUP = 'deploy'
SERVICES = ['cloudformation', 's3', 's3control']

_NAME_MAX = 50
_ALIAS_MAX = 63
_ALIAS_SHAPE = re.compile(r"^[a-z0-9]([a-z0-9\-]*[a-z0-9])?$")
_KEY = "inbound/manifest.txt"


def _template(bucket: str, point: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Store": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": bucket}},
            "Door": {
                "Type": "AWS::S3::AccessPoint",
                "Properties": {"Bucket": {"Ref": "Store"}, "Name": point},
            },
        },
        "Outputs": {"DoorAlias": {"Value": {"Fn::GetAtt": ["Door", "Alias"]}}},
    })


def _undeploy(cfn, stack_id: str) -> None:
    """Delete the stack and wait until it is DELETE_COMPLETE."""
    cfn.delete_stack(StackName=stack_id)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _delete_key(s3, bucket: str, key: str):
    def undo() -> None:
        try:
            s3.delete_object(Bucket=bucket, Key=key)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise
    return undo


def _error(fn) -> tuple:
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to fail, it returned {result!r}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:deploy", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """An access point named at the 50-character maximum gets an Alias of at most 63 characters,
    the same through GetAtt and GetAccessPoint, that S3 accepts in place of the bucket name.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    s3c = ctx.client("s3control")

    bucket = ctx.unique_name("sim2real-xsvc-apal-")
    point = (ctx.unique_name("sim2real-ap-") + "-" + "q" * _NAME_MAX)[:_NAME_MAX]
    assert len(point) == _NAME_MAX, f"access point name is {len(point)} characters"

    stack_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-apal-"),
        TemplateBody=_template(bucket, point),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda: _undeploy(cfn, stack_id))
    cfn.get_waiter("stack_create_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )
    outputs = cfn.describe_stacks(StackName=stack_id)["Stacks"][0].get("Outputs", [])
    alias = {o["OutputKey"]: o["OutputValue"] for o in outputs}.get("DoorAlias")

    described = s3c.get_access_point(AccountId=ctx.account, Name=point)
    assert described["Bucket"] == bucket, f"access point fronts {described['Bucket']!r}"
    assert alias == described["Alias"], (
        f"GetAtt Alias and GetAccessPoint Alias differ: {alias!r} vs {described['Alias']!r}"
    )
    assert len(alias) <= _ALIAS_MAX, f"alias is {len(alias)} characters, over {_ALIAS_MAX}"
    assert _ALIAS_SHAPE.match(alias), f"alias {alias!r} is not a bucket-name-shaped label"
    assert alias not in (point, bucket), "the alias must be its own name, not the access point's"

    body = f"written through the alias of {point}".encode()
    s3.put_object(Bucket=alias, Key=_KEY, Body=body)
    ctx.on_cleanup(_delete_key(s3, bucket, _KEY))
    stored = s3.get_object(Bucket=bucket, Key=_KEY)["Body"].read()
    assert stored == body, f"bucket holds {stored!r} under the key written through the alias"
    listed = [o["Key"] for o in s3.list_objects_v2(Bucket=alias).get("Contents", [])]
    assert listed == [_KEY], f"listing through the alias returned {listed!r}"

    s3.delete_object(Bucket=alias, Key=_KEY)
    err = _error(lambda: s3.head_object(Bucket=bucket, Key=_KEY))
    assert err == ("404", "Not Found"), f"object deleted through the alias still answers {err!r}"
    _undeploy(cfn, stack_id)
    err = _error(lambda: s3c.get_access_point(AccountId=ctx.account, Name=point))
    want = ("NoSuchAccessPoint", "The specified accesspoint does not exist")
    assert err == want, f"GetAccessPoint after the stack delete: expected {want!r}, got {err!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
