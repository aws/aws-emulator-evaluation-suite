"""create-flow-kms-alias-arn-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-flow-kms-alias-arn-rejected"
GROUP = "encryption"
SERVICES = ["appflow", "kms"]

_PRINCIPAL = "appflow.amazonaws.com"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_KEY_NOT_FOUND = (
    "The request was rejected because a specified KMS ARN, or an ARN in a key policy, "
    "is either not valid or not found."
)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _bucket(ctx, s3, role: str, actions: list[str]) -> str:
    name = ctx.unique_name(f"sim2real-xsvc-{role}-").lower()
    if ctx.region == "us-east-1":  # S3 refuses a LocationConstraint naming us-east-1
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def _drop(b=name) -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=b):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=b, Key=obj["Key"])
        s3.delete_bucket(Bucket=b)

    ctx.on_cleanup(_teardown(_drop, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_policy(Bucket=name, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": _PRINCIPAL},
            "Action": actions,
            "Resource": [f"arn:aws:s3:::{name}", f"arn:aws:s3:::{name}/*"],
        }],
    }))
    return name


def _create(appflow, name: str, src: str, dst: str, kms_arn: str) -> dict:
    return appflow.create_flow(
        flowName=name,
        kmsArn=kms_arn,
        triggerConfig={"triggerType": "OnDemand"},
        sourceFlowConfig={"connectorType": "S3", "sourceConnectorProperties": {"S3": {
            "bucketName": src, "bucketPrefix": "orders",
            "s3InputFormatConfig": {"s3InputFileType": "CSV"}}}},
        destinationFlowConfigList=[{"connectorType": "S3", "destinationConnectorProperties": {"S3": {
            "bucketName": dst, "bucketPrefix": "copied",
            "s3OutputFormatConfig": {"fileType": "CSV"}}}}],
        tasks=[{"sourceFields": ["ref", "total"], "connectorOperator": {"S3": "PROJECTION"},
                "taskType": "Filter"}]
        + [{"sourceFields": [f], "connectorOperator": {"S3": "NO_OP"}, "destinationField": f,
            "taskType": "Map", "taskProperties": {}} for f in ("ref", "total")],
        tags={"sim2real": CHECK},
    )


def _new_key(ctx, kms, purpose: str) -> str:
    """A symmetric customer key, scheduled for deletion at cleanup; returns its shape-checked ARN."""
    arn = kms.create_key(
        Description=f"sim2real-xsvc appflow {purpose} key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda a=arn: kms.schedule_key_deletion(KeyId=a, PendingWindowInDays=7))
    pattern = rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{_UUID}"
    assert re.fullmatch(pattern, arn), (
        f"CreateKey returned Arn {arn!r}, not shaped like arn:<partition>:kms:<region>:<account>:key/<uuid>"
    )
    return arn


def _resolve_alias(kms, alias_arn: str) -> dict:
    """DescribeKey through the alias ARN, polled while a new alias becomes visible."""
    deadline = time.monotonic() + 60.0
    while True:
        try:
            return kms.describe_key(KeyId=alias_arn)["KeyMetadata"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException" or time.monotonic() > deadline:
                raise
        time.sleep(2)


def _grants(kms, key_arn: str) -> list[dict]:
    found: list[dict] = []
    for page in kms.get_paginator("list_grants").paginate(KeyId=key_arn):
        found.extend(page["Grants"])
    return found


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFlow refuses an alias ARN for an enabled customer key with ResourceNotFoundException,
    creating no flow and no grant on the aliased key; the same request naming a key's own ARN is
    accepted and grants AppFlow use of that key.

    Reference: https://docs.aws.amazon.com/appflow/1.0/APIReference/API_CreateFlow.html
    """
    kms, s3, appflow = ctx.client("kms"), ctx.client("s3"), ctx.client("appflow")
    key_arn = _new_key(ctx, kms, "aliased")
    control_arn = _new_key(ctx, kms, "control")
    alias = "alias/" + ctx.unique_name("sim2real-xsvc-flowkey-")
    kms.create_alias(AliasName=alias, TargetKeyId=key_arn)
    ctx.on_cleanup(_teardown(lambda a=alias: kms.delete_alias(AliasName=a), "NotFoundException"))
    alias_arn = f"arn:{key_arn.split(':')[1]}:kms:{ctx.region}:{ctx.account}:{alias}"
    resolved = _resolve_alias(kms, alias_arn)
    assert resolved["Arn"] == key_arn and resolved["KeyState"] == "Enabled", (
        f"KMS resolves the alias ARN to a key in state {resolved.get('KeyState')!r} "
        f"that {'is' if resolved['Arn'] == key_arn else 'is not'} the aliased key"
    )

    src = _bucket(ctx, s3, "src", ["s3:ListBucket", "s3:GetObject"])
    dst = _bucket(ctx, s3, "dst", [
        "s3:PutObject", "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts",
        "s3:ListBucketMultipartUploads", "s3:GetBucketAcl", "s3:PutObjectAcl",
    ])
    s3.put_object(Bucket=src, Key="orders/day.csv", Body=b"ref,total\nR7,12.50\n")

    via_alias = ctx.unique_name("sim2real-xsvc-byalias-")
    # Registered first: a target that wrongly accepts the request leaves a flow to delete.
    ctx.on_cleanup(_teardown(lambda f=via_alias: appflow.delete_flow(flowName=f, forceDelete=True),
                             "ResourceNotFoundException"))
    got = _refusal(lambda: _create(appflow, via_alias, src, dst, alias_arn))
    assert got == ("ResourceNotFoundException", _KEY_NOT_FOUND), (
        f"CreateFlow with the key's alias ARN answered {got!r}"
    )
    absent = _refusal(lambda: appflow.describe_flow(flowName=via_alias))
    assert absent == ("ResourceNotFoundException", f"There is no flow with the name {via_alias}"), (
        f"DescribeFlow after the refused create answered {absent!r}"
    )
    via_key = ctx.unique_name("sim2real-xsvc-bykey-")
    _create(appflow, via_key, src, dst, control_arn)
    ctx.on_cleanup(_teardown(lambda f=via_key: appflow.delete_flow(flowName=f, forceDelete=True),
                             "ResourceNotFoundException"))
    read = appflow.describe_flow(flowName=via_key)
    assert read.get("kmsArn") == control_arn, (
        f"the flow created with the key ARN reports kmsArn {read.get('kmsArn')!r}"
    )
    left = ctx.time_left()
    left = 120.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(60.0, left - 60.0))
    while True:
        granted = _grants(kms, control_arn)
        if granted or time.monotonic() > deadline:
            break
        time.sleep(2)
    grantees = {g.get("GranteePrincipal") for g in granted}
    expected = {_PRINCIPAL, f"appflow.{ctx.region}.amazonaws.com"}
    assert grantees == expected, (
        f"the accepted create granted its key to {sorted(map(str, grantees))!r}, "
        f"expected {sorted(expected)!r}"
    )
    # Read once the accepted create's grants are visible, so a delayed stray grant has had as long;
    # the aliased key is new, so any grant to any grantee on it came from the refused create.
    stray = _grants(kms, key_arn)
    assert stray == [], (
        f"the refused create left {len(stray)} grant(s) on the aliased key, to "
        f"{sorted({str(g.get('GranteePrincipal')) for g in stray})!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
