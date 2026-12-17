"""flow-output-read-without-decrypt-on-flow-key-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "flow-output-read-without-decrypt-on-flow-key-rejected"
GROUP = "encryption"
SERVICES = ["appflow", "kms", "s3"]

_PRINCIPAL = "appflow.amazonaws.com"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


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
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(result)!r}")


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


def _reader_role(ctx, iam, bucket: str) -> tuple[str, str]:
    """A role this account may assume whose only permission is s3:GetObject in ``bucket``."""
    name = ctx.unique_name("sim2real-xsvc-reader-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole",
    }]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=name: iam.delete_role(RoleName=r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="read-objects", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:GetObject",
                       "Resource": f"arn:aws:s3:::{bucket}/*"}],
    }))
    ctx.on_cleanup(_teardown(
        lambda r=name: iam.delete_role_policy(RoleName=r, PolicyName="read-objects"), "NoSuchEntity"))
    return name, arn


def _assume(ctx, sts, role_arn: str) -> dict:
    """Credentials for ``role_arn``, retried while the new role's trust propagates."""
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName="flow-output-reader")["Credentials"]
            return {"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _read(s3, bucket: str, key: str) -> bytes:
    return s3.get_object(Bucket=bucket, Key=key)["Body"].read()


def _read_when_allowed(s3, bucket: str, key: str) -> bytes:
    """GetObject, retried on AccessDenied while a just-granted permission propagates."""
    for attempt in range(10):
        try:
            return _read(s3, bucket, key)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An object a flow wrote to S3 under its customer managed key is refused to a reader holding
    s3:GetObject but not kms:Decrypt on that key, and served once Decrypt is granted.

    Reference: https://docs.aws.amazon.com/appflow/latest/userguide/data-protection.html
    """
    kms, s3, appflow = ctx.client("kms"), ctx.client("s3"), ctx.client("appflow")
    iam, sts = ctx.client("iam"), ctx.client("sts")
    meta = kms.create_key(
        Description="sim2real-xsvc appflow output key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_arn = meta["Arn"]
    key_shape = rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{_UUID}"
    assert re.fullmatch(key_shape, key_arn), (
        f"CreateKey returned Arn {key_arn!r}, not shaped like arn:<partition>:kms:<region>:<account>:key/<uuid>"
    )
    ctx.on_cleanup(lambda a=key_arn: kms.schedule_key_deletion(KeyId=a, PendingWindowInDays=7))

    src = _bucket(ctx, s3, "src", ["s3:ListBucket", "s3:GetObject"])
    dst = _bucket(ctx, s3, "dst", [
        "s3:PutObject", "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts",
        "s3:ListBucketMultipartUploads", "s3:GetBucketAcl", "s3:PutObjectAcl",
    ])
    s3.put_object(Bucket=src, Key="ledger/entries.csv", Body=b"entry,amount\nE1,40\n")
    plain = b"written by the account, stored with S3 managed keys\n"
    s3.put_object(Bucket=dst, Key="control/plain.txt", Body=plain)

    flow = ctx.unique_name("sim2real-xsvc-ledger-")
    appflow.create_flow(
        flowName=flow,
        kmsArn=key_arn,
        triggerConfig={"triggerType": "OnDemand"},
        sourceFlowConfig={"connectorType": "S3", "sourceConnectorProperties": {"S3": {
            "bucketName": src, "bucketPrefix": "ledger",
            "s3InputFormatConfig": {"s3InputFileType": "CSV"}}}},
        destinationFlowConfigList=[{"connectorType": "S3", "destinationConnectorProperties": {"S3": {
            "bucketName": dst, "bucketPrefix": "posted",
            "s3OutputFormatConfig": {"fileType": "JSON"}}}}],
        tasks=[{"sourceFields": ["entry", "amount"], "connectorOperator": {"S3": "PROJECTION"},
                "taskType": "Filter"}]
        + [{"sourceFields": [f], "connectorOperator": {"S3": "NO_OP"}, "destinationField": f,
            "taskType": "Map", "taskProperties": {}} for f in ("entry", "amount")],
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda f=flow: appflow.delete_flow(flowName=f, forceDelete=True),
                             "ResourceNotFoundException"))
    execution = appflow.start_flow(flowName=flow)["executionId"]
    assert re.fullmatch(_UUID, execution), "StartFlow returned an executionId that is not a UUID"
    left = ctx.time_left()
    left = 600.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(300.0, left - 120.0))
    record = None
    while True:
        for rec in appflow.describe_flow_execution_records(flowName=flow)["flowExecutions"]:
            if rec["executionId"] == execution:
                record = rec
        if record and record["executionStatus"] in ("Successful", "Error"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the flow run did not finish; last record {record!r}")
        time.sleep(2)
    assert record["executionStatus"] == "Successful", f"the flow run ended {record!r}"
    keys = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=dst, Prefix="posted/")
            for o in page.get("Contents", [])]
    assert len(keys) == 1, f"the run wrote {len(keys)} objects under posted/, expected 1"
    written = keys[0]
    head = s3.head_object(Bucket=dst, Key=written)
    assert head.get("ServerSideEncryption") == "aws:kms", (
        f"the flow's output is stored with {head.get('ServerSideEncryption')!r}, expected 'aws:kms'"
    )
    assert head.get("SSEKMSKeyId") == key_arn, (
        "the flow's output is encrypted under a key other than the flow's customer managed key"
    )
    owner_view = _read(s3, dst, written)

    role, role_arn = _reader_role(ctx, iam, dst)
    creds = _assume(ctx, sts, role_arn)
    reader = ctx.client("s3", creds=creds)
    session_arn = ctx.client("sts", creds=creds).get_caller_identity()["Arn"]
    assert re.fullmatch(
        rf"arn:[^:]+:sts::{ctx.account}:assumed-role/{re.escape(role)}/flow-output-reader",
        session_arn), f"GetCallerIdentity as the reader returned Arn {session_arn!r}"
    got_plain = _read_when_allowed(reader, dst, "control/plain.txt")
    assert got_plain == plain, f"the reader got {got_plain!r} for the S3-managed control object"

    refused = _refusal(lambda: _read(reader, dst, written))
    assert refused == ("AccessDenied", (
        f"User: {session_arn} is not authorized to perform: kms:Decrypt on resource: {key_arn} "
        "because no identity-based policy allows the kms:Decrypt action"
    )), f"GetObject of the flow's output without kms:Decrypt answered {refused!r}"

    iam.put_role_policy(RoleName=role, PolicyName="decrypt-flow-key", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "kms:Decrypt", "Resource": key_arn}],
    }))
    ctx.on_cleanup(_teardown(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="decrypt-flow-key"), "NoSuchEntity"))
    allowed = _read_when_allowed(reader, dst, written)
    assert allowed == owner_view, "with kms:Decrypt the reader got different bytes than the owner"
    rows = [json.loads(line) for line in allowed.decode().splitlines() if line.strip()]
    assert rows == [{"entry": "E1", "amount": "40"}], f"the flow's output holds {rows!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
