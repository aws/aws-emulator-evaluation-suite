"""annotation-list-entry-agrees-with-get-annotation."""
from __future__ import annotations

import time
from email.utils import parsedate_to_datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotation-list-entry-agrees-with-get-annotation"
GROUP = "annotations"
SERVICES = ["s3"]


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object version, then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _listed(s3, bucket: str, key: str) -> dict:
    """Every annotation entry on the object, by name, across all pages."""
    entries, token = {}, None
    while True:
        args = {"Bucket": bucket, "Key": key}
        if token:
            args["ContinuationToken"] = token
        page = s3.list_object_annotations(**args)
        for entry in page.get("Annotations", []):
            assert entry["AnnotationName"] not in entries, f"{entry['AnnotationName']!r} listed twice"
            entries[entry["AnnotationName"]] = entry
        token = page.get("NextContinuationToken")
        if not token:
            return entries


def _whole_second(when):
    """A timestamp truncated to the second, the precision both surfaces share."""
    return when.replace(microsecond=0)


def _await_server_clock_past(ctx, s3, bucket: str, instant) -> None:
    """Poll the service's own Date header until it reads a later second than `instant`."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(5.0, min(20.0, (left if left is not None else 60.0) - 30.0))
    while True:
        headers = s3.head_bucket(Bucket=bucket)["ResponseMetadata"]["HTTPHeaders"]
        now = parsedate_to_datetime(headers["date"])
        if now > instant:
            return
        assert time.monotonic() < deadline, f"the service clock stayed at {now}, not past {instant}"
        time.sleep(0.5)


def _agree(s3, bucket: str, key: str, name: str, entry: dict, payload: bytes) -> tuple:
    """Assert the list entry and GetObjectAnnotation describe the same stored payload.

    Returns its ETag and its LastModified to the second."""
    got = s3.get_object_annotation(Bucket=bucket, Key=key, AnnotationName=name)
    body = got["AnnotationPayload"].read()
    assert body == payload, f"{name!r} read back {body!r}, expected {payload!r}"
    assert entry["ETag"] == got["ETag"], (
        f"{name!r}: listed ETag {entry['ETag']!r} differs from the Get ETag {got['ETag']!r}"
    )
    listed_at = _whole_second(entry["LastModified"])
    got_at = _whole_second(got["LastModified"])
    assert listed_at == got_at, f"{name!r}: listed LastModified {listed_at} differs from Get {got_at}"
    assert entry["Size"] == got["ContentLength"] == len(payload), (
        f"{name!r}: listed Size {entry['Size']!r}, Get ContentLength {got['ContentLength']!r}, "
        f"payload length {len(payload)}"
    )
    assert entry.get("ReplicationStatus") == got.get("ReplicationStatus"), (
        f"{name!r}: listed ReplicationStatus {entry.get('ReplicationStatus')!r} differs from Get "
        f"{got.get('ReplicationStatus')!r}"
    )
    return got["ETag"], got_at


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Each ListObjectAnnotations entry carries the ETag, LastModified, size and replication status
    that GetObjectAnnotation reports, both surfaces advance ETag and LastModified on a rewrite, and
    an untouched sibling keeps both."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-annagree-")
    args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))

    key = "datasets/sensor-readings.parquet"
    s3.put_object(Bucket=bucket, Key=key, Body=b"PAR1-readings-PAR1")
    payloads = {
        "calibration": b'{"offset": 0.25, "unit": "celsius"}',
        "lineage": b"source: station-7\nbatch: 2041\nreviewed: true\n",
    }
    for name, payload in payloads.items():
        s3.put_object_annotation(Bucket=bucket, Key=key, AnnotationName=name, AnnotationPayload=payload)

    entries = _listed(s3, bucket, key)
    assert sorted(entries) == sorted(payloads), f"listed annotations {sorted(entries)!r}, expected {sorted(payloads)!r}"
    first = {name: _agree(s3, bucket, key, name, entries[name], payloads[name]) for name in payloads}
    etags = {name: etag for name, (etag, _) in first.items()}
    written_at = {name: at for name, (_, at) in first.items()}
    assert etags["calibration"] != etags["lineage"], "two different payloads were given one ETag"
    _await_server_clock_past(ctx, s3, bucket, max(written_at.values()))

    rewritten = b'{"offset": -0.5, "unit": "celsius", "rev": 2}'
    s3.put_object_annotation(Bucket=bucket, Key=key, AnnotationName="calibration",
                             AnnotationPayload=rewritten)
    after = _listed(s3, bucket, key)
    assert sorted(after) == sorted(payloads), f"the rewrite changed the listed names to {sorted(after)!r}"
    new_etag, got_at = _agree(s3, bucket, key, "calibration", after["calibration"], rewritten)
    assert new_etag != etags["calibration"], "rewriting the payload left the annotation's ETag unchanged"
    listed_at = _whole_second(after["calibration"]["LastModified"])
    assert listed_at > written_at["calibration"], (
        f"the rewritten annotation lists LastModified {listed_at}, not after its first write at "
        f"{written_at['calibration']}"
    )
    assert got_at > written_at["calibration"], (
        f"GetObjectAnnotation reports LastModified {got_at} for the rewrite, not after its first "
        f"write at {written_at['calibration']}"
    )
    kept_etag, kept_at = _agree(s3, bucket, key, "lineage", after["lineage"], payloads["lineage"])
    assert kept_etag == etags["lineage"], "rewriting one annotation changed the ETag of its sibling"
    assert kept_at == written_at["lineage"], (
        f"rewriting one annotation moved its sibling's LastModified from {written_at['lineage']} "
        f"to {kept_at}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
