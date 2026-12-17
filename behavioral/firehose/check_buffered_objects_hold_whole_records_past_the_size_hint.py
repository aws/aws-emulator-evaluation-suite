"""buffered-objects-hold-whole-records-past-the-size-hint."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "buffered-objects-hold-whole-records-past-the-size-hint"
GROUP = "buffering"
SERVICES = ["firehose"]

_RECORD_BYTES = 450_000
_RECORD_COUNT = 3
_HINT_MIB = 1


def _teardown(undo, *not_found):
    """A cleanup that runs ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _payload(index: int) -> bytes:
    """One newline-terminated record of fixed size whose body is derived from its index."""
    head = f"part-{index:02d}|".encode()
    seed = hashlib.sha256(head).hexdigest().encode()
    body_len = _RECORD_BYTES - len(head) - 1
    body = (seed * (body_len // len(seed) + 1))[:body_len]
    return head + body + b"\n"


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


def _make_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-fhrec-").lower()
    args = {"Bucket": name}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)

    def _empty_then_delete():
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=name, Key=obj["Key"])
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(_empty_then_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _make_role(ctx, iam, bucket: str) -> str:
    name = ctx.unique_name("sim2real-fhrec-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "firehose.amazonaws.com"},
                       "Action": "sts:AssumeRole"},
                      {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def _drop_role():
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_teardown(_drop_role, "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket",
                       "s3:AbortMultipartUpload", "s3:ListBucketMultipartUploads"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="deliver-to-bucket", PolicyDocument=json.dumps(access))
    return arn


def _prove_bucket_access(ctx, role_arn: str, bucket: str) -> None:
    """Write one object as the delivery role, retried until its new bucket permission is live."""
    sts = ctx.client("sts")
    delay = 2.0
    for attempt in range(10):
        try:
            keys = sts.assume_role(RoleArn=role_arn, RoleSessionName="bucket-probe")["Credentials"]
            as_role = ctx.client("s3", creds={"aws_access_key_id": keys["AccessKeyId"],
                                              "aws_secret_access_key": keys["SecretAccessKey"],
                                              "aws_session_token": keys["SessionToken"]})
            as_role.put_object(Bucket=bucket, Key="probe/ready", Body=b"ready")
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)


def _create_stream(fh, **kwargs):
    """CreateDeliveryStream, retried while a just-created role is not yet assumable."""
    delay = 2.0
    for attempt in range(10):
        try:
            return fh.create_delivery_stream(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidArgumentException" or "assume role" not in err.get("Message", "")
                    or attempt == 9):
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _delete_stream(ctx, fh, name: str) -> None:
    fh.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    deadline = time.monotonic() + 45.0
    while time.monotonic() < deadline:
        try:
            fh.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2.0)
    raise AssertionError(f"Firehose stream still listed 45 s after its delete: {name}")


def _wait_active(ctx, fh, name: str) -> dict:
    deadline = time.monotonic() + _cap(ctx, 240.0)
    status = None
    while time.monotonic() < deadline:
        desc = fh.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]
        status = desc["DeliveryStreamStatus"]
        if status == "ACTIVE":
            return desc
        time.sleep(2.0)
    raise AssertionError(f"stream did not reach ACTIVE; last status {status!r}")


def _delivered(s3, bucket: str) -> list:
    keys = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="records/"):
        keys.extend((o["Key"], o["Size"]) for o in page.get("Contents", []))
    return keys


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A size hint is honoured at record boundaries: records whose sum passes the hint are never
    cut, so every delivered object is a run of whole records and together they hold every record.

    Reference: https://docs.aws.amazon.com/firehose/latest/APIReference/API_BufferingHints.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    fh = ctx.client("firehose")

    bucket = _make_bucket(ctx, s3)
    role_arn = _make_role(ctx, iam, bucket)
    _prove_bucket_access(ctx, role_arn, bucket)
    name = ctx.unique_name("sim2real-fhrec-")
    _create_stream(
        fh,
        DeliveryStreamName=name,
        DeliveryStreamType="DirectPut",
        ExtendedS3DestinationConfiguration={
            "RoleARN": role_arn,
            "BucketARN": f"arn:aws:s3:::{bucket}",
            "Prefix": "records/",
            "BufferingHints": {"SizeInMBs": _HINT_MIB, "IntervalInSeconds": 60},
            "CompressionFormat": "UNCOMPRESSED",
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _delete_stream(ctx, fh, name), "ResourceNotFoundException"))
    desc = _wait_active(ctx, fh, name)
    hints = desc["Destinations"][0]["ExtendedS3DestinationDescription"]["BufferingHints"]
    assert hints == {"SizeInMBs": _HINT_MIB, "IntervalInSeconds": 60}, f"stored hints {hints!r}"

    sent = [_payload(i) for i in range(_RECORD_COUNT)]
    total = sum(len(r) for r in sent)
    assert total > _HINT_MIB * 1024 * 1024, f"records total {total} bytes, not past the hint"
    put = fh.put_record_batch(DeliveryStreamName=name, Records=[{"Data": r} for r in sent])
    assert put["FailedPutCount"] == 0, f"batch put reported failures: {put['RequestResponses']!r}"

    # Delivery waits for the hint or the 60 s interval; back off so the long wait stays cheap.
    deadline = time.monotonic() + _cap(ctx, 600.0)
    delay = 2.0
    objects = _delivered(s3, bucket)
    while sum(size for _, size in objects) < total and time.monotonic() < deadline:
        time.sleep(delay)  # poll-interval: delivery follows a 60 s buffer interval
        delay = min(delay * 2, 15.0)
        objects = _delivered(s3, bucket)
    landed = sum(size for _, size in objects)
    assert landed >= total, f"{landed} of {total} bytes delivered across {len(objects)} object(s)"

    wanted = set(sent)
    seen = set()
    for key, size in objects:
        body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        assert len(body) == size, f"object read {len(body)} bytes, listing said {size}"
        pieces = body.splitlines(keepends=True)
        cut = [len(p) for p in pieces if p not in wanted]
        assert not cut, (
            f"an object of {size} bytes holds {len(cut)} piece(s) that are not whole records, "
            f"sizes {cut!r}; each record is {_RECORD_BYTES} bytes"
        )
        seen.update(pieces)
    missing = sorted(r[:8].decode() for r in wanted - seen)
    assert not missing, f"records never delivered: {missing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
