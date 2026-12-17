"""customer-key-flow-grants-appflow-use-of-the-key."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "customer-key-flow-grants-appflow-use-of-the-key"
GROUP = "encryption"
SERVICES = ["appflow", "kms"]

_PRINCIPAL = "appflow.amazonaws.com"
_DATA_OPS = {"Encrypt", "Decrypt", "GenerateDataKey"}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _own_key(ctx, kms) -> str:
    """A symmetric key of this check's own, scheduled for deletion last."""
    meta = kms.create_key(
        Description="sim2real-xsvc appflow flow key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    arn = meta["Arn"]
    ctx.on_cleanup(lambda a=arn: kms.schedule_key_deletion(KeyId=a, PendingWindowInDays=7))
    assert re.fullmatch(
        rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/"
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", arn), (
        f"CreateKey returned Arn {arn!r}, not a key ARN in this account and Region"
    )
    return arn


def _bucket(ctx, s3, role: str, actions: list[str]) -> str:
    """A bucket whose policy lets the AppFlow principal perform ``actions``."""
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


def _grants(kms, key_arn: str) -> list[dict]:
    out: list[dict] = []
    for page in kms.get_paginator("list_grants").paginate(KeyId=key_arn):
        out.extend(page["Grants"])
    return out


def _appflow_grants(kms, key_arn: str, budget_s: float) -> list[dict]:
    """Grants to the AppFlow principal on the key, polled until at least one is listed."""
    deadline = time.monotonic() + budget_s
    while True:
        found = [g for g in _grants(kms, key_arn) if g.get("GranteePrincipal") == _PRINCIPAL]
        if found or time.monotonic() > deadline:
            return found
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A flow created with a customer managed key leaves the key policy as it was and grants the
    AppFlow principal encrypt, decrypt and data-key use of the key, read back from KMS.

    Reference: https://docs.aws.amazon.com/appflow/latest/userguide/data-protection.html
    """
    kms, s3, appflow = ctx.client("kms"), ctx.client("s3"), ctx.client("appflow")
    key_arn = _own_key(ctx, kms)
    src = _bucket(ctx, s3, "src", ["s3:ListBucket", "s3:GetObject"])
    dst = _bucket(ctx, s3, "dst", [
        "s3:PutObject", "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts",
        "s3:ListBucketMultipartUploads", "s3:GetBucketAcl", "s3:PutObjectAcl",
    ])
    s3.put_object(Bucket=src, Key="rows/batch.csv", Body=b"sku,qty\nA-1,3\n")

    policy_before = json.loads(kms.get_key_policy(KeyId=key_arn, PolicyName="default")["Policy"])
    before = _grants(kms, key_arn)
    assert before == [], f"a freshly created key already lists grants: {before!r}"

    flow = ctx.unique_name("sim2real-xsvc-cmkflow-")
    appflow.create_flow(
        flowName=flow,
        kmsArn=key_arn,
        triggerConfig={"triggerType": "OnDemand"},
        sourceFlowConfig={"connectorType": "S3", "sourceConnectorProperties": {"S3": {
            "bucketName": src, "bucketPrefix": "rows",
            "s3InputFormatConfig": {"s3InputFileType": "CSV"}}}},
        destinationFlowConfigList=[{"connectorType": "S3", "destinationConnectorProperties": {"S3": {
            "bucketName": dst, "bucketPrefix": "out",
            "s3OutputFormatConfig": {"fileType": "JSON"}}}}],
        tasks=[{"sourceFields": ["sku", "qty"], "connectorOperator": {"S3": "PROJECTION"},
                "taskType": "Filter"}]
        + [{"sourceFields": [f], "connectorOperator": {"S3": "NO_OP"}, "destinationField": f,
            "taskType": "Map", "taskProperties": {}} for f in ("sku", "qty")],
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda f=flow: appflow.delete_flow(flowName=f, forceDelete=True),
                             "ResourceNotFoundException"))

    described = appflow.describe_flow(flowName=flow)
    assert described.get("kmsArn") == key_arn, (
        f"DescribeFlow kmsArn {described.get('kmsArn')!r} is not the key passed to CreateFlow"
    )

    left = ctx.time_left()
    left = 120.0 if left is None else left
    granted = _appflow_grants(kms, key_arn, max(5.0, min(60.0, left - 60.0)))
    assert granted, (
        f"no grant to {_PRINCIPAL} on the flow's key; grantees listed: "
        f"{sorted({g.get('GranteePrincipal') for g in _grants(kms, key_arn)})!r}"
    )
    root = f"arn:aws:iam::{ctx.account}:root"
    for g in granted:
        missing = _DATA_OPS - set(g.get("Operations", []))
        assert not missing, f"a grant to {_PRINCIPAL} lacks operations {sorted(missing)!r}: {g!r}"
        assert g.get("IssuingAccount") == root, (
            f"grant issued by {g.get('IssuingAccount')!r}, expected the key's own account root"
        )
    flow_scope = f"aws:appflow::{ctx.account}:flow/*"
    scoped = [g for g in granted
              if g.get("Constraints", {}).get("EncryptionContextSubset", {}).get("FlowArn") == flow_scope]
    assert scoped, (
        f"no grant to {_PRINCIPAL} is constrained to encryption context FlowArn={flow_scope!r}; "
        f"constraints seen: {[g.get('Constraints') for g in granted]!r}"
    )

    policy_after = json.loads(kms.get_key_policy(KeyId=key_arn, PolicyName="default")["Policy"])
    assert policy_after == policy_before, (
        f"the key policy changed when the flow was created: {policy_after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
