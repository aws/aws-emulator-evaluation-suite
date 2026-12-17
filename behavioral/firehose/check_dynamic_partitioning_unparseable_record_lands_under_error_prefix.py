"""dynamic-partitioning-unparseable-record-lands-under-error-prefix."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dynamic-partitioning-unparseable-record-lands-under-error-prefix"
GROUP = "partitioning"
SERVICES = ["firehose"]

_OK_ROOT = "routed/"
_ERR_ROOT = "failed/"
_RECORD_ID = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_S3_ACTIONS = [
    "s3:AbortMultipartUpload", "s3:GetBucketLocation", "s3:GetObject",
    "s3:ListBucket", "s3:ListBucketMultipartUploads", "s3:PutObject",
]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _new_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-fhdp-err-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _drain_and_drop(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _drain_and_drop(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
            if errors:
                raise AssertionError(f"DeleteObjects could not remove {len(errors)} object(s): {errors[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _delivery_role(ctx, iam, bucket: str) -> str:
    name = ctx.unique_name("sim2real-fhdp-err-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "firehose.amazonaws.com"}, "Action": "sts:AssumeRole",
    }]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": _S3_ACTIONS,
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
    }]}
    iam.put_role_policy(RoleName=name, PolicyName="deliver", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="deliver"), "NoSuchEntity"))
    return arn


def _create_stream(fh, name: str, destination: dict) -> None:
    # A new role's trust reaches Firehose some seconds after IAM answers; no read shows it.
    for attempt in range(10):
        try:
            fh.create_delivery_stream(
                DeliveryStreamName=name, DeliveryStreamType="DirectPut",
                ExtendedS3DestinationConfiguration=destination,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidArgumentException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _remove_stream(fh, name: str) -> None:
    fh.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        try:
            fh.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"delivery stream {name!r} was still present 45 s after its delete")


def _until_active(fh, name: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        desc = fh.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]
        status = desc["DeliveryStreamStatus"]
        if status == "ACTIVE":
            return
        assert status == "CREATING", f"stream left CREATING for {status!r}: {desc.get('FailureDescription')!r}"
        assert time.monotonic() < deadline, f"stream still {status!r} after {budget_s} s"
        time.sleep(2)


def _objects(s3, bucket: str, seen: dict) -> dict:
    """Every delivered object, key -> body; ``seen`` caches bodies, since Firehose never rewrites one."""
    found = {}
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            key = obj["Key"]
            if key not in seen:
                seen[key] = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
            found[key] = seen[key]
    return found


def _error_documents(body: bytes) -> list:
    """The error documents an error-output object carries, one JSON document per line."""
    return [json.loads(line) for line in body.splitlines() if line.strip()]


def _error_payloads(body: bytes) -> list:
    """The raw records an error-output object carries."""
    docs = _error_documents(body)
    assert all("rawData" in d for d in docs), f"an error document lacks rawData: {docs!r}"
    return [base64.b64decode(d["rawData"]) for d in docs]


# timing:real-time — buffer: 60 s https://docs.aws.amazon.com/firehose/latest/dev/buffering-hints.html
@tags("axis:negative-delivery", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """With dynamic partitioning on, a record jq cannot parse is accepted by PutRecordBatch but is
    delivered only under the error output prefix, while its JSON siblings reach their partition.

    Reference: https://docs.aws.amazon.com/firehose/latest/dev/dynamic-partitioning-error-handling.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    fh = ctx.client("firehose")

    bucket = _new_bucket(ctx, s3)
    role_arn = _delivery_role(ctx, iam, bucket)
    stream = ctx.unique_name("sim2real-fhdp-err-")
    team = "blue"
    destination = {
        "RoleARN": role_arn,
        "BucketARN": f"arn:aws:s3:::{bucket}",
        "Prefix": _OK_ROOT + "team=!{partitionKeyFromQuery:team}/",
        "ErrorOutputPrefix": _ERR_ROOT + "!{firehose:error-output-type}/",
        "BufferingHints": {"SizeInMBs": 64, "IntervalInSeconds": 60},
        "DynamicPartitioningConfiguration": {"Enabled": True},
        "ProcessingConfiguration": {"Enabled": True, "Processors": [
            {"Type": "MetadataExtraction", "Parameters": [
                {"ParameterName": "MetadataExtractionQuery", "ParameterValue": "{team: .team}"},
                {"ParameterName": "JsonParsingEngine", "ParameterValue": "JQ-1.6"},
            ]},
            {"Type": "AppendDelimiterToRecord", "Parameters": []},
        ]},
    }
    _create_stream(fh, stream, destination)
    ctx.on_cleanup(_teardown(lambda: _remove_stream(fh, stream), "ResourceNotFoundException"))
    _until_active(fh, stream, 240)

    good = [json.dumps({"team": team, "seq": i, "tag": ctx.unique_name("ok-")}).encode() for i in range(2)]
    broken = ("unparseable " + ctx.unique_name("raw-")).encode()
    sent_at = time.monotonic()
    resp = fh.put_record_batch(
        DeliveryStreamName=stream,
        Records=[{"Data": good[0]}, {"Data": broken}, {"Data": good[1]}],
    )
    assert resp["FailedPutCount"] == 0, f"ingestion refused records: {resp['RequestResponses']!r}"
    entries = resp["RequestResponses"]
    assert len(entries) == 3 and all("ErrorCode" not in e for e in entries), (
        f"every record, the unparseable one included, should be accepted: {entries!r}"
    )
    ids = [e.get("RecordId") for e in entries]
    bad = [i for i, r in enumerate(ids) if not (isinstance(r, str) and _RECORD_ID.fullmatch(r))]
    assert bad == [], (
        f"entries {bad} lack a RecordId shaped as an opaque base64 token of at least 16 characters; "
        f"lengths {[len(r) if isinstance(r, str) else 0 for r in ids]}"
    )
    assert len(set(ids)) == 3, f"the three accepted records should carry distinct RecordIds; {len(set(ids))} distinct"

    ok_dir = f"{_OK_ROOT}team={team}/"
    left = ctx.time_left()
    cap = 240.0 if left is None else max(5.0, min(240.0, left - 90.0))
    deadline = time.monotonic() + cap
    bodies: dict = {}
    pause = 2.0
    while True:
        found = _objects(s3, bucket, bodies)
        routed = b"".join(v for k, v in found.items() if k.startswith(ok_dir))
        failed = {k: v for k, v in found.items() if k.startswith(_ERR_ROOT)}
        if all(g in routed for g in good) and failed:
            break
        assert time.monotonic() < deadline, (
            f"after {cap:.0f} s the bucket held {sorted(found)!r}; expected both records under "
            f"{ok_dir!r} and an object under {_ERR_ROOT!r}"
        )
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)
    latency = time.monotonic() - sent_at

    assert sorted(routed.split(b"\n")) == sorted(good), (
        f"the partition should hold exactly the two JSON records, newline-separated: {routed!r}"
    )
    err_dirs = sorted({k[len(_ERR_ROOT):].split("/", 1)[0] for k in failed})
    assert err_dirs == ["metadata-extraction-failed"], (
        f"!{{firehose:error-output-type}} expanded to {err_dirs!r} in keys {sorted(failed)!r}"
    )
    verdicts = sorted({(d.get("errorCode"), d.get("errorMessage"))
                       for body in failed.values() for d in _error_documents(body)})
    assert verdicts == [("DynamicPartitioning.MetadataExtractionFailed", "Non JSON record provided")], (
        f"the error documents carry (errorCode, errorMessage) {verdicts!r}"
    )
    raw = [p for body in failed.values() for p in _error_payloads(body)]
    assert raw == [broken], f"the error output should carry only the unparseable record, got {raw!r}"

    # The unparseable record must never reach a partition, however late a flush lands.
    window = max(10.0, 3 * latency)
    hold_until = time.monotonic() + window
    strays: set = set()
    pause = 2.0
    while True:
        snapshot = _objects(s3, bucket, bodies)
        strays |= {k for k, v in snapshot.items()
                   if not (k.startswith(ok_dir) or k.startswith(_ERR_ROOT))
                   or (k.startswith(_OK_ROOT) and broken in v)}
        if time.monotonic() >= hold_until:
            break
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
    assert strays == set(), (
        f"over {window:.0f} s, objects outside the partition or holding the unparseable record "
        f"appeared: {sorted(strays)!r}"
    )
    late_raw = [p for k, v in snapshot.items() if k.startswith(_ERR_ROOT) for p in _error_payloads(v)]
    assert late_raw == [broken], f"the error output changed after the first flush: {late_raw!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
