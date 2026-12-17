"""flow-log-to-a-bucket-whose-default-kms-key-is-a-key-id-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "flow-log-to-a-bucket-whose-default-kms-key-is-a-key-id-rejected"
GROUP = "flow-log-destinations"
SERVICES = ["ec2", "kms", "s3"]

_LABEL = [{"Key": "sim2real", "Value": "flow-log-kms-key-id-bucket"}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless it is ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _key_policy(account: str, partition: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "Owner", "Effect": "Allow",
             "Principal": {"AWS": f"arn:{partition}:iam::{account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "FlowLogDelivery", "Effect": "Allow",
             "Principal": {"Service": "delivery.logs.amazonaws.com"},
             "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*",
                        "kms:GenerateDataKey*", "kms:DescribeKey"],
             "Resource": "*",
             "Condition": {"StringEquals": {"aws:SourceAccount": account}}},
        ],
    })


def _retire_key(kms, key_id: str) -> None:
    """Schedule the key's deletion; an already pending key is accepted only once read as such."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state != "PendingDeletion":
            raise


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _vpc_flow_logs(ec2, vpc_id: str) -> list:
    pages = ec2.get_paginator("describe_flow_logs").paginate(
        Filters=[{"Name": "resource-id", "Values": [vpc_id]}])
    return [f for page in pages for f in page["FlowLogs"]]


def _delete_flow_log(ec2, flow_log_id: str, vpc_id: str) -> None:
    """Delete the flow log and wait until the VPC lists none, so delivery stops before the key."""
    left = ec2.delete_flow_logs(FlowLogIds=[flow_log_id]).get("Unsuccessful", [])
    codes = [u["Error"]["Code"] for u in left]
    if codes and codes != ["InvalidFlowLogId.NotFound"]:
        raise AssertionError(f"DeleteFlowLogs left {left!r}")
    deadline = time.monotonic() + 60
    while _vpc_flow_logs(ec2, vpc_id):
        if time.monotonic() > deadline:
            raise AssertionError(f"flow log {flow_log_id} still listed 60s after its delete")
        time.sleep(2)


def _create_flow_log(ctx, ec2, vpc_id: str, bucket_arn: str) -> dict:
    resp = ec2.create_flow_logs(
        ResourceIds=[vpc_id], ResourceType="VPC", TrafficType="ALL",
        LogDestinationType="s3", LogDestination=bucket_arn,
        TagSpecifications=[{"ResourceType": "vpc-flow-log", "Tags": _LABEL}])
    for flow_log_id in resp.get("FlowLogIds", []):
        ctx.on_cleanup(lambda fid=flow_log_id: _delete_flow_log(ec2, fid, vpc_id))
    return resp


def _encrypt_by_default(s3, bucket: str, key: str) -> None:
    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={"Rules": [
        {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms",
                                                "KMSMasterKeyID": key}}]})


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A VPC flow log to an S3 bucket whose SSE-KMS default names its key by key id is refused as
    undeliverable for that VPC, and the same bucket accepts it once the default names the key ARN.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-troubleshooting.html
    """
    ec2 = ctx.client("ec2")
    kms = ctx.client("kms")
    s3 = ctx.client("s3")

    key = kms.create_key(Description="sim2real-xsvc flow log bucket default key",
                         Tags=[{"TagKey": "sim2real", "TagValue": "flow-log-kms-key-id-bucket"}],
                         )["KeyMetadata"]
    key_id, key_arn = key["KeyId"], key["Arn"]
    ctx.on_cleanup(_teardown(lambda: _retire_key(kms, key_id), "NotFoundException"))
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", key_id), (
        f"CreateKey answered a key id shaped {len(key_id)} chars, not a bare UUID")
    key_arn_shape = rf"arn:([^:]+):kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(key_id)}"
    arn_match = re.fullmatch(key_arn_shape, key_arn)
    assert arn_match, "CreateKey answered a key ARN that is not this Region's key ARN for its id"
    partition = arn_match.group(1)
    kms.put_key_policy(KeyId=key_id, PolicyName="default",
                       Policy=_key_policy(ctx.account, partition))

    bucket = ctx.unique_name("sim2real-xsvc-flkid-").lower()
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _LABEL})
    bucket_arn = f"arn:{partition}:s3:::{bucket}"

    vpc_id = ec2.create_vpc(CidrBlock="10.84.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": _LABEL}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), "CreateVpc answered an id not shaped vpc-<hex>"

    _encrypt_by_default(s3, bucket, key_id)
    stored = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]
    by_default = stored["Rules"][0]["ApplyServerSideEncryptionByDefault"]
    assert by_default["KMSMasterKeyID"] == key_id, f"bucket default key reads {by_default!r}"

    refused = _create_flow_log(ctx, ec2, vpc_id, bucket_arn)
    assert refused.get("FlowLogIds", []) == [], (
        f"a flow log was created into the key-id bucket: {refused.get('FlowLogIds')!r}")
    failures = [(u.get("ResourceId"), u["Error"]["Code"], u["Error"]["Message"])
                for u in refused.get("Unsuccessful", [])]
    assert failures == [(vpc_id, "400", f"LogDestination: {bucket} is undeliverable")], (
        f"CreateFlowLogs reported {failures!r} for the key-id bucket")
    listed = _vpc_flow_logs(ec2, vpc_id)
    assert listed == [], f"the refused VPC lists flow logs {listed!r}"

    _encrypt_by_default(s3, bucket, key_arn)
    accepted = _create_flow_log(ctx, ec2, vpc_id, bucket_arn)
    assert accepted.get("Unsuccessful", []) == [], (
        f"the key-ARN bucket refused the flow log: {accepted['Unsuccessful']!r}")
    ids = accepted.get("FlowLogIds", [])
    assert len(ids) == 1, f"CreateFlowLogs returned {ids!r}, expected one flow log id"
    assert re.fullmatch(r"fl-[0-9a-f]{8,17}", ids[0]), f"flow log id {ids[0]!r} is not fl-<hex>"

    deadline = time.monotonic() + 60
    while True:
        logs = _vpc_flow_logs(ec2, vpc_id)
        if logs:
            break
        assert time.monotonic() < deadline, "the accepted flow log never listed for the VPC"
        time.sleep(2)
    listed_ids = [f["FlowLogId"] for f in logs]
    assert all(re.fullmatch(r"fl-[0-9a-f]{8,17}", fid) for fid in listed_ids), (
        f"DescribeFlowLogs lists ids {listed_ids!r} not shaped fl-<hex>")
    assert listed_ids == ids, f"the VPC lists {logs!r}"
    assert logs[0]["LogDestination"] == bucket_arn, f"destination {logs[0]['LogDestination']!r}"
    assert logs[0]["LogDestinationType"] == "s3", f"type {logs[0]['LogDestinationType']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
