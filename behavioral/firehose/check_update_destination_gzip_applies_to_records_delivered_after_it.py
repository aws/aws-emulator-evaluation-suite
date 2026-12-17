"""update-destination-gzip-applies-to-records-delivered-after-it."""
from __future__ import annotations

import gzip
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-destination-gzip-applies-to-records-delivered-after-it"
GROUP = "update-destination"
SERVICES = ["firehose"]

_TAG = {"Key": "sim2real", "Value": CHECK}
_PREFIX = "landed/"
_GZIP_MAGIC = b"\x1f\x8b"
_MAX_PROBES = 24
_ACTIVE_BUDGET_S = 300.0
_LAND_BUDGET_S = 240.0
_SWITCH_BUDGET_S = 600.0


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


def _clear_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        keys = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _clear_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _clear_stream(fh, name: str) -> None:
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


def _writer_role(ctx, iam, bucket: str) -> str:
    role = ctx.unique_name("sim2real-fhgz-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "firehose.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"sts:ExternalId": ctx.account}}}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _clear_role(iam, role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket",
                   "s3:AbortMultipartUpload", "s3:ListBucketMultipartUploads"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}]}
    iam.put_role_policy(RoleName=role, PolicyName="write-landing",
                        PolicyDocument=json.dumps(grant))
    return arn


def _describe(fh, name: str) -> dict:
    return fh.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]


def _objects(s3, bucket: str, seen: dict) -> dict:
    """Every object under the landing prefix, key -> raw bytes, fetching only keys not yet read."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=_PREFIX):
        for obj in page.get("Contents", []):
            if obj["Key"] not in seen:
                seen[obj["Key"]] = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read()
    return seen


def _lines(raw: bytes) -> list[str]:
    text = gzip.decompress(raw) if raw.startswith(_GZIP_MAGIC) else raw
    return [ln for ln in text.decode().split("\n") if ln]


def _put(fh, name: str, tag: str) -> str:
    line = json.dumps({"tag": tag})
    fh.put_record(DeliveryStreamName=name, Record={"Data": (line + "\n").encode()})
    return line


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """After UpdateDestination switches a live stream from UNCOMPRESSED to GZIP, later records land
    in .gz objects holding valid gzip, while the record delivered before the switch stays plain.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    fh = ctx.client("firehose")

    bucket = ctx.unique_name("sim2real-fhgz-")
    if ctx.region == "us-east-1":  # the one Region whose CreateBucket takes no LocationConstraint
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _clear_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})
    role_arn = _writer_role(ctx, iam, bucket)

    name = ctx.unique_name("sim2real-fhgz-")
    dest = {"RoleARN": role_arn, "BucketARN": f"arn:aws:s3:::{bucket}", "Prefix": _PREFIX,
            "ErrorOutputPrefix": "failed/", "CompressionFormat": "UNCOMPRESSED",
            "BufferingHints": {"SizeInMBs": 1, "IntervalInSeconds": 0}}
    for attempt in range(10):
        try:
            fh.create_delivery_stream(DeliveryStreamName=name, DeliveryStreamType="DirectPut",
                                      ExtendedS3DestinationConfiguration=dest, Tags=[_TAG])
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidArgumentException" or not _role_not_ready(err["Message"])
                    or attempt == 9):
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: _clear_stream(fh, name), "ResourceNotFoundException"))

    deadline = time.monotonic() + min(_ACTIVE_BUDGET_S, (ctx.time_left() or 900.0) - 120)
    while (desc := _describe(fh, name))["DeliveryStreamStatus"] != "ACTIVE":
        assert desc["DeliveryStreamStatus"] == "CREATING", (
            f"stream left CREATING for {desc['DeliveryStreamStatus']!r}")
        assert time.monotonic() < deadline, "stream never reached ACTIVE"
        time.sleep(2)

    before = _put(fh, name, "before-switch")
    seen: dict = {}
    deadline = time.monotonic() + min(_LAND_BUDGET_S, (ctx.time_left() or 900.0) - 300)
    while not any(before in _lines(raw) for raw in _objects(s3, bucket, seen).values()):
        assert time.monotonic() < deadline, f"the first record never reached s3://{bucket}"
        time.sleep(2)
    first = [k for k, raw in seen.items() if before in _lines(raw)]
    assert all(not k.endswith(".gz") and not seen[k].startswith(_GZIP_MAGIC) for k in first), (
        f"the record put before the switch landed compressed, in {first!r}")

    fh.update_destination(
        DeliveryStreamName=name, CurrentDeliveryStreamVersionId=desc["VersionId"],
        DestinationId=desc["Destinations"][0]["DestinationId"],
        ExtendedS3DestinationUpdate={"CompressionFormat": "GZIP"})
    switched = _describe(fh, name)["Destinations"][0]["ExtendedS3DestinationDescription"]
    assert switched["CompressionFormat"] == "GZIP", (
        f"describe reports CompressionFormat {switched['CompressionFormat']!r} after the update")

    # The new format reaches delivery within minutes, not at once: keep putting one fresh record
    # per probe until one lands in a gzip object.
    after: list[str] = []
    gz_keys: list[str] = []
    switch_deadline = time.monotonic() + min(_SWITCH_BUDGET_S, (ctx.time_left() or 900.0) - 90)
    for probe in range(_MAX_PROBES):
        after.append(_put(fh, name, f"after-switch-{probe}"))
        for _ in range(5):
            _objects(s3, bucket, seen)
            gz_keys = [k for k in seen if k.endswith(".gz")]
            if gz_keys:
                break
            # poll-interval: one listing per 4 s keeps a minutes-long switch within the call budget
            time.sleep(4)
        if gz_keys or time.monotonic() > switch_deadline:
            break
    assert gz_keys, (
        f"no .gz object appeared after {len(after)} records put following the switch; "
        f"objects: {sorted(seen)!r}")

    for key in gz_keys:
        raw = seen[key]
        assert raw.startswith(_GZIP_MAGIC), f"{key!r} ends in .gz but starts {raw[:4]!r}"
        lines = _lines(raw)
        assert lines and set(lines) <= set(after), (
            f"gzip object {key!r} holds lines not put after the switch: {lines[:3]!r}")
    plain = [k for k in seen if not k.endswith(".gz")]
    assert all(not seen[k].startswith(_GZIP_MAGIC) for k in plain), (
        f"objects without .gz hold gzip bytes: {[k for k in plain if seen[k][:2] == _GZIP_MAGIC]!r}")
    delivered = [ln for raw in seen.values() for ln in _lines(raw)]
    assert set(delivered) <= set(after) | {before}, (
        f"delivered lines never put: {sorted(set(delivered) - set(after) - {before})[:3]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
