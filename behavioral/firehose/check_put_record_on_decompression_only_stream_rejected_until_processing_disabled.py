"""put-record-on-decompression-only-stream-rejected-until-processing-disabled."""
from __future__ import annotations

import base64
import binascii
import gzip
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-record-on-decompression-only-stream-rejected-until-processing-disabled"
GROUP = "data-plane"
SERVICES = ["firehose"]

_TAG = [{"Key": "sim2real", "Value": "fh-decompress-only"}]
_ID_MIN = 64


def _looks_like_record_id(candidate) -> bool:
    """A RecordId is an opaque string of padded standard base64, many characters long."""
    if not isinstance(candidate, str) or len(candidate) < _ID_MIN:
        return False
    try:
        base64.b64decode(candidate, validate=True)
        return True
    except binascii.Error:
        return False


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn):
    """(code, message) of the ClientError ``fn`` raises; an acceptance raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected PutRecord to be refused, but it was accepted: {result!r}")


def _remove_bucket(s3, bucket: str) -> None:
    try:
        while True:
            listing = s3.list_objects_v2(Bucket=bucket)
            doomed = [{"Key": o["Key"]} for o in listing.get("Contents", [])]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed})
            if not listing.get("IsTruncated"):
                break
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _remove_stream(fh, name: str) -> None:
    """Delete the stream and block until DescribeDeliveryStream reports it gone."""
    deadline = time.monotonic() + 600.0
    sent = False
    nap = 2.0
    while True:
        try:
            if not sent:
                fh.delete_delivery_stream(DeliveryStreamName=name)
                sent = True
            fh.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"stream {name!r} still exists 600 s after its delete")
        time.sleep(nap)
        nap = min(nap * 1.5, 10.0)


def _describe_when_active(fh, name: str) -> dict:
    deadline = time.monotonic() + 240.0
    status = None
    while time.monotonic() < deadline:
        desc = fh.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]
        status = desc["DeliveryStreamStatus"]
        if status == "ACTIVE":
            return desc
        time.sleep(2.0)
    raise AssertionError(f"stream {name!r} never became ACTIVE; last status {status!r}")


def _objects(s3, bucket: str, prefix: str) -> list[str]:
    names: list[str] = []
    token = None
    while True:
        args = {"Bucket": bucket, "Prefix": prefix}
        if token:
            args["ContinuationToken"] = token
        page = s3.list_objects_v2(**args)
        names.extend(o["Key"] for o in page.get("Contents", []))
        if not page.get("IsTruncated"):
            return sorted(names)
        token = page["NextContinuationToken"]


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A stream whose only processor is Decompression refuses a direct PutRecord with
    InvalidSourceException; once UpdateDestination disables processing, the identical record is
    accepted and lands in S3 exactly once.
    """
    fh = ctx.client("firehose")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-fhdo-")
    role = ctx.unique_name("sim2real-fhdo-role-")
    stream = ctx.unique_name("sim2real-fhdo-")

    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(lambda b=bucket: _remove_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAG})

    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Principal": {"Service": "firehose.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Description="sim2real firehose writer", Tags=_TAG,
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="bucket-write",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Action": ["s3:AbortMultipartUpload", "s3:GetBucketLocation",
                                      "s3:GetObject", "s3:ListBucket",
                                      "s3:ListBucketMultipartUploads", "s3:PutObject"],
                           "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="bucket-write"),
        "NoSuchEntity",
    ))

    config = {
        "RoleARN": role_arn,
        "BucketARN": f"arn:aws:s3:::{bucket}",
        "Prefix": "landed/",
        "ErrorOutputPrefix": "failed/",
        "BufferingHints": {"IntervalInSeconds": 0, "SizeInMBs": 1},
        "CompressionFormat": "UNCOMPRESSED",
        "ProcessingConfiguration": {
            "Enabled": True,
            "Processors": [{"Type": "Decompression", "Parameters": [
                {"ParameterName": "CompressionFormat", "ParameterValue": "GZIP"}]}],
        },
    }
    # A role made moments ago reads as InvalidArgumentException until IAM propagates it.
    wait = 2.0
    for attempt in range(10):
        try:
            fh.create_delivery_stream(
                DeliveryStreamName=stream, DeliveryStreamType="DirectPut",
                ExtendedS3DestinationConfiguration=config, Tags=_TAG,
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidArgumentException" or attempt == 9:
                raise
            time.sleep(wait)
            wait = min(wait * 1.6, 20.0)
    ctx.on_cleanup(lambda n=stream: _remove_stream(fh, n))

    desc = _describe_when_active(fh, stream)
    before = desc["Destinations"][0]["ExtendedS3DestinationDescription"]["ProcessingConfiguration"]
    assert before["Enabled"] is True and [p["Type"] for p in before["Processors"]] == [
        "Decompression"
    ], f"the new stream describes its processing as {before!r}, expected Decompression alone"

    marker = ctx.unique_name("sim2real-direct-")
    payload = gzip.compress(f"{marker}\n".encode("utf-8"))

    got = _refused(lambda: fh.put_record(DeliveryStreamName=stream, Record={"Data": payload}))
    want = (
        "InvalidSourceException",
        f"Put to Firehose failed for AccountId: {ctx.account}, FirehoseName: {stream} "
        "because the request is not originating from CloudWatch.",
    )
    assert got == want, f"PutRecord with Decompression enabled answered {got!r}, expected {want!r}"

    fh.update_destination(
        DeliveryStreamName=stream,
        CurrentDeliveryStreamVersionId=desc["VersionId"],
        DestinationId=desc["Destinations"][0]["DestinationId"],
        ExtendedS3DestinationUpdate={"ProcessingConfiguration": {"Enabled": False}},
    )
    after_desc = _describe_when_active(fh, stream)
    after = (after_desc["Destinations"][0]["ExtendedS3DestinationDescription"]
             ["ProcessingConfiguration"])
    assert after["Enabled"] is False, (
        f"after UpdateDestination the stream describes its processing as {after!r}, "
        f"expected Enabled False"
    )
    assert int(after_desc["VersionId"]) == int(desc["VersionId"]) + 1, (
        f"UpdateDestination moved VersionId from {desc['VersionId']!r} to "
        f"{after_desc['VersionId']!r}, expected one increment"
    )

    # The updated configuration reaches the ingest path asynchronously; the refusal persists
    # until it does, so the identical record is resent with backoff.
    accepted = None
    nap = 2.0
    for attempt in range(10):
        try:
            accepted = fh.put_record(DeliveryStreamName=stream, Record={"Data": payload})
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidSourceException" or attempt == 9:
                raise
            time.sleep(nap)
            nap = min(nap * 1.6, 15.0)
    record_id = (accepted or {}).get("RecordId")
    id_len = len(record_id) if isinstance(record_id, str) else None
    assert _looks_like_record_id(record_id), (
        f"PutRecord after disabling processing returned a RecordId of type "
        f"{type(record_id).__name__} and length {id_len!r}, expected a padded standard base64 "
        f"string of at least {_ID_MIN} characters"
    )

    landed = b""
    deadline = time.monotonic() + 300.0
    while True:
        landed = b"".join(
            s3.get_object(Bucket=bucket, Key=k)["Body"].read()
            for k in _objects(s3, bucket, "landed/")
        )
        if landed:
            break
        if time.monotonic() > deadline:
            raise AssertionError("the accepted record reached no object under landed/ in 300 s")
        time.sleep(2.0)
    # Unprocessed, the stream stores the gzip bytes as sent: one accepted record, nothing refused.
    assert landed == payload, (
        f"the delivered bytes ({len(landed)}) differ from the one accepted record ({len(payload)});"
        f" the object begins {landed[:80]!r}"
    )
    failed = _objects(s3, bucket, "failed/")
    assert failed == [], f"the stream wrote {len(failed)} object(s) under failed/: {failed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
