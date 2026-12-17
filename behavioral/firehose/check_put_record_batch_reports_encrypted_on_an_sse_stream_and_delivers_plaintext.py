"""put-record-batch-reports-encrypted-on-an-sse-stream-and-delivers-plaintext."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-record-batch-reports-encrypted-on-an-sse-stream-and-delivers-plaintext"
GROUP = "encryption"
SERVICES = ["firehose"]

_TAG = {"Key": "sim2real", "Value": CHECK}
_BATCH = 3
_BATCH_ATTEMPTS = 6


def _role_not_ready(message: str) -> bool:
    """Firehose's answers while a just-created role has not yet reached it."""
    return "unable to assume role" in message or "security token included" in message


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


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _make_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-fhsse-")
    if ctx.region == "us-east-1":  # the one Region whose CreateBucket takes no LocationConstraint
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})
    return bucket


def _delete_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _make_delivery_role(ctx, iam, bucket: str) -> str:
    """A role Firehose assumes, allowed to write only into ``bucket``."""
    role = ctx.unique_name("sim2real-fhsse-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "firehose.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"sts:ExternalId": ctx.account}}}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket",
                   "s3:AbortMultipartUpload", "s3:ListBucketMultipartUploads"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}]}
    iam.put_role_policy(RoleName=role, PolicyName="deliver",
                        PolicyDocument=json.dumps(access))
    return arn


def _delete_stream(fh, name: str) -> None:
    fh.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        try:
            fh.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"delivery stream {name!r} still present 240 s after delete")


def _create_stream(ctx, fh, name: str, s3_config: dict, **extra) -> None:
    """CreateDeliveryStream, retried only while IAM has not yet let Firehose assume the role."""
    for attempt in range(10):
        try:
            fh.create_delivery_stream(DeliveryStreamName=name, DeliveryStreamType="DirectPut",
                                      ExtendedS3DestinationConfiguration=s3_config,
                                      Tags=[_TAG], **extra)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidArgumentException" or not _role_not_ready(err["Message"]):
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: _delete_stream(fh, name), "ResourceNotFoundException"))


def _wait_ready(ctx, fh, name: str, want_sse: str) -> dict:
    deadline = time.monotonic() + min(300.0, (ctx.time_left() or 900.0) - 90)
    while True:
        desc = fh.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]
        sse = desc.get("DeliveryStreamEncryptionConfiguration", {}).get("Status", "DISABLED")
        if desc["DeliveryStreamStatus"] == "ACTIVE" and sse == want_sse:
            return desc
        if desc["DeliveryStreamStatus"] == "CREATING_FAILED" or sse == "ENABLING_FAILED":
            raise AssertionError(f"stream {name!r} failed: status "
                                 f"{desc['DeliveryStreamStatus']!r}, encryption {sse!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"stream {name!r} never reached ACTIVE with encryption "
                                 f"{want_sse}: status {desc['DeliveryStreamStatus']!r}, "
                                 f"encryption {sse!r}")
        time.sleep(2)


def _batch(fh, name: str, label: str, n: int) -> tuple[dict, list[str]]:
    lines = [json.dumps({"leg": label, "n": i, "pad": "x" * (7 * i)}) for i in range(n)]
    resp = fh.put_record_batch(DeliveryStreamName=name,
                               Records=[{"Data": (ln + "\n").encode()} for ln in lines])
    assert resp["FailedPutCount"] == 0, (
        f"{label}: FailedPutCount was {resp['FailedPutCount']!r}: {resp['RequestResponses']!r}")
    entries = resp["RequestResponses"]
    assert len(entries) == n and all(e.get("RecordId") for e in entries), (
        f"{label}: expected {n} entries each with a RecordId, got {entries!r}")
    return resp, lines


def _delivered_lines(s3, bucket: str, prefix: str) -> list[str]:
    lines: list[str] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            body = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read()
            lines.extend(ln for ln in body.decode().split("\n") if ln)
    return lines


def _wait_delivered(ctx, s3, bucket: str, prefix: str, expected: list[str]) -> list[str]:
    deadline = time.monotonic() + min(300.0, (ctx.time_left() or 900.0) - 60)
    while True:
        got = _delivered_lines(s3, bucket, prefix)
        if set(expected) <= set(got):
            return got
        if time.monotonic() > deadline:
            missing = sorted(set(expected) - set(got))
            raise AssertionError(f"{len(missing)} record(s) never reached s3://{bucket}/{prefix}: "
                                 f"{missing[:3]!r}; delivered {len(got)} line(s)")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """PutRecordBatch reports Encrypted=True on a stream created with server-side encryption and
    Encrypted=False on its plaintext twin, and both deliver the identical records to S3 in clear.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    fh = ctx.client("firehose")

    bucket = _make_bucket(ctx, s3)
    role_arn = _make_delivery_role(ctx, iam, bucket)

    def config(prefix: str) -> dict:
        return {"RoleARN": role_arn, "BucketARN": f"arn:aws:s3:::{bucket}", "Prefix": prefix,
                "ErrorOutputPrefix": f"err-{prefix}", "CompressionFormat": "UNCOMPRESSED",
                "BufferingHints": {"SizeInMBs": 1, "IntervalInSeconds": 0}}

    sealed = ctx.unique_name("sim2real-fhsse-on-")
    clear = ctx.unique_name("sim2real-fhsse-off-")
    _create_stream(ctx, fh, sealed, config("sealed/"),
                   DeliveryStreamEncryptionConfigurationInput={"KeyType": "AWS_OWNED_CMK"})
    _create_stream(ctx, fh, clear, config("clear/"))

    sealed_desc = _wait_ready(ctx, fh, sealed, "ENABLED")
    _wait_ready(ctx, fh, clear, "DISABLED")
    key_type = sealed_desc["DeliveryStreamEncryptionConfiguration"].get("KeyType")
    assert key_type == "AWS_OWNED_CMK", f"the encrypted stream reports KeyType {key_type!r}"

    # Records written right after encryption turns ENABLED may still be reported unencrypted, so
    # the batch is resent (fresh records each time, all expected at S3) until one reports True.
    sealed_sent: list[str] = []
    encrypted = None
    for attempt in range(_BATCH_ATTEMPTS):
        resp, lines = _batch(fh, sealed, f"sealed-{attempt}", _BATCH)
        sealed_sent.extend(lines)
        encrypted = resp.get("Encrypted")
        if encrypted is True:
            break
        time.sleep(2)
    assert encrypted is True, (
        f"PutRecordBatch on a stream with encryption ENABLED reported Encrypted={encrypted!r} "
        f"after {_BATCH_ATTEMPTS} batches")

    clear_resp, clear_sent = _batch(fh, clear, "clear", _BATCH)
    assert clear_resp.get("Encrypted") is False, (
        f"PutRecordBatch on a stream without encryption reported "
        f"Encrypted={clear_resp.get('Encrypted')!r}, expected False")

    sealed_got = _wait_delivered(ctx, s3, bucket, "sealed/", sealed_sent)
    clear_got = _wait_delivered(ctx, s3, bucket, "clear/", clear_sent)
    assert set(sealed_got) == set(sealed_sent), (
        f"the encrypted stream delivered lines it was never sent: "
        f"{sorted(set(sealed_got) - set(sealed_sent))[:3]!r}")
    assert set(clear_got) == set(clear_sent), (
        f"the plaintext stream delivered lines it was never sent: "
        f"{sorted(set(clear_got) - set(clear_sent))[:3]!r}")
    decoded = [json.loads(ln)["leg"] for ln in sealed_got]
    assert all(leg.startswith("sealed-") for leg in decoded), (
        f"objects under the encrypted stream's prefix decode to legs {sorted(set(decoded))!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
