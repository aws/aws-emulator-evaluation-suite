"""put-destination-to-firehose-with-role-lacking-put-record-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-destination-to-firehose-with-role-lacking-put-record-rejected"
GROUP = "destinations"
SERVICES = ["firehose", "logs"]

# A stream deletes in the background; the run deletes it in-band and cleanup only backs that up.
_CLEANUP_WAIT_S = 45.0
_DELETE_WAIT_S = 240.0


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object, then the bucket; a late delivery is removed on the next round."""
    for attempt in range(8):
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 8))


def _delete_stream(firehose, name: str, budget_s: float) -> None:
    """Delete the stream and wait until it is gone, so its role and bucket outlive it."""
    try:
        firehose.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            firehose.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"stream {name!r} still described {budget_s:.0f} s after its delete")


def _role(ctx, iam, partition: str, prefix: str, service: str,
          condition: dict) -> tuple[str, str]:
    name = ctx.unique_name(prefix)[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": service},
            "Action": "sts:AssumeRole", "Condition": condition,
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    want = f"arn:{partition}:iam::{ctx.account}:role/{name}"
    assert arn == want, f"CreateRole answered ARN {arn!r}, expected {want!r}"
    return name, arn


def _put_inline(ctx, iam, role: str, policy_name: str, doc: dict) -> None:
    iam.put_role_policy(RoleName=role, PolicyName=policy_name, PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy_name), "NoSuchEntity"))


def _active_stream(ctx, firehose, iam, s3, partition: str) -> str:
    """An ACTIVE DirectPut stream into the check's own bucket; returns its ARN."""
    bucket = ctx.unique_name("sim2real-xsvc-fhneg-").lower()[:63]
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # us-east-1 takes no LocationConstraint
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    writer, writer_arn = _role(ctx, iam, partition, "sim2real-xsvc-fhneg-w-",
                               "firehose.amazonaws.com", {"StringEquals": {"sts:ExternalId": ctx.account}})
    _put_inline(ctx, iam, writer, "write-bucket", {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket",
                       "s3:AbortMultipartUpload", "s3:ListBucketMultipartUploads"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    })
    name = ctx.unique_name("sim2real-xsvc-fhneg-")[:64]
    for attempt in range(10):
        try:
            firehose.create_delivery_stream(
                DeliveryStreamName=name, DeliveryStreamType="DirectPut",
                ExtendedS3DestinationConfiguration={
                    "RoleARN": writer_arn, "BucketARN": f"arn:aws:s3:::{bucket}",
                    "BufferingHints": {"SizeInMBs": 1, "IntervalInSeconds": 60},
                },
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            # The writer role is not yet assumable right after it is created.
            if exc.response["Error"]["Code"] != "InvalidArgumentException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda: _delete_stream(firehose, name, _CLEANUP_WAIT_S))
    deadline = time.monotonic() + 240
    while True:
        desc = firehose.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]
        if desc["DeliveryStreamStatus"] == "ACTIVE":
            arn = desc["DeliveryStreamARN"]
            want = f"arn:{partition}:firehose:{ctx.region}:{ctx.account}:deliverystream/{name}"
            assert arn == want, f"DescribeDeliveryStream answered ARN {arn!r}, expected {want!r}"
            return arn
        assert desc["DeliveryStreamStatus"] == "CREATING", (
            f"stream {name!r} reached status {desc['DeliveryStreamStatus']!r}, not ACTIVE")
        assert time.monotonic() < deadline, f"stream {name!r} not ACTIVE after 240 s"
        time.sleep(2)


def _put_destination_once_role_works(logs, name: str, target: str, role_arn: str) -> dict:
    """PutDestination, retried only while a new role cannot yet carry the test record."""
    for attempt in range(10):
        try:
            return logs.put_destination(destinationName=name, targetArn=target, roleArn=role_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


# CloudWatch Logs sends a test record through the role when the destination is put.
_UNDELIVERABLE = (
    "Could not deliver test message to specified destination. Check if the destination is valid."
)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but succeeded: {got!r}")


def _listed_names(logs, prefix: str) -> list[str]:
    names = []
    for page in logs.get_paginator("describe_destinations").paginate(DestinationNamePrefix=prefix):
        names.extend(d["destinationName"] for d in page["destinations"])
    return names


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutDestination to a Firehose stream is refused with InvalidParameterException while its role
    may not put records into the stream, and accepted once the role may.
    """
    firehose = ctx.client("firehose")
    logs = ctx.client("logs")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    sts = ctx.client("sts")

    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    stream_arn = _active_stream(ctx, firehose, iam, s3, partition)
    source = {"ArnLike": {"aws:SourceArn": f"arn:{partition}:logs:{ctx.region}:{ctx.account}:*"}}
    can_put = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Action": ["firehose:PutRecord", "firehose:PutRecordBatch"],
            "Resource": stream_arn,
        }],
    }
    allowed, allowed_arn = _role(ctx, iam, partition, "sim2real-xsvc-fhneg-ok-",
                                 "logs.amazonaws.com", source)
    _put_inline(ctx, iam, allowed, "put-into-stream", can_put)
    # The refused role may read the stream but not write to it.
    lacking, lacking_arn = _role(ctx, iam, partition, "sim2real-xsvc-fhneg-no-",
                                 "logs.amazonaws.com", source)
    _put_inline(ctx, iam, lacking, "describe-only", {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Action": "firehose:DescribeDeliveryStream", "Resource": stream_arn,
        }],
    })

    prefix = ctx.unique_name("sim2real-xsvc-fhneg-")
    control, refused = f"{prefix}-control", f"{prefix}-refused"
    made = _put_destination_once_role_works(logs, control, stream_arn, allowed_arn)
    ctx.on_cleanup(_teardown(lambda: logs.delete_destination(destinationName=control),
                             "ResourceNotFoundException"))
    assert made["destination"]["targetArn"] == stream_arn, (
        f"the control destination targets {made['destination'].get('targetArn')!r}")

    got = _refusal(lambda: logs.put_destination(
        destinationName=refused, targetArn=stream_arn, roleArn=lacking_arn))
    if got[0] != "InvalidParameterException":
        ctx.on_cleanup(_teardown(lambda: logs.delete_destination(destinationName=refused),
                                 "ResourceNotFoundException"))
    assert got == ("InvalidParameterException", _UNDELIVERABLE), (
        f"PutDestination with a role that may not put records answered {got!r}, expected "
        f"InvalidParameterException with {_UNDELIVERABLE!r}")
    names = _listed_names(logs, prefix)
    assert names == [control], f"after the refusal the destinations under the prefix are {names!r}"

    # Restore: grant the refused role the write, and the identical call is accepted.
    _put_inline(ctx, iam, lacking, "put-into-stream", can_put)
    again = _put_destination_once_role_works(logs, refused, stream_arn, lacking_arn)
    ctx.on_cleanup(_teardown(lambda: logs.delete_destination(destinationName=refused),
                             "ResourceNotFoundException"))
    assert again["destination"]["roleArn"] == lacking_arn, (
        f"the accepted destination carries role {again['destination'].get('roleArn')!r}")
    names = sorted(_listed_names(logs, prefix))
    assert names == sorted([control, refused]), f"the destinations under the prefix are {names!r}"

    # Unwire the destinations, then delete the stream in-band so its roles and bucket outlive it.
    logs.delete_destination(destinationName=refused)
    logs.delete_destination(destinationName=control)
    _delete_stream(firehose, stream_arn.rsplit("/", 1)[1], _DELETE_WAIT_S)

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
