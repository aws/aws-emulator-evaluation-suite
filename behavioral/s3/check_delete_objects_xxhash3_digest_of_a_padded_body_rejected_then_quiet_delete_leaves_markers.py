"""delete-objects-xxhash3-digest-of-a-padded-body-rejected-then-quiet-delete-leaves-markers."""

from __future__ import annotations

import base64
import re

from awscrt.checksums import XXHash
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-objects-xxhash3-digest-of-a-padded-body-rejected-then-quiet-delete-leaves-markers"
GROUP = "data_integrity"
SERVICES = ["s3"]

_LEDGER = {"ledger/2031-q1.csv": b"region,total\nnorth,17\n", "ledger/2031-q2.csv": b"region,total\nsouth,42\n"}
_HEADER = "x-amz-checksum-xxhash3"
_VERSION_ID = re.compile(r"[A-Za-z0-9._-]{16,}")


def _xxh3_b64(data: bytes) -> str:
    """Base64 of the 64-bit XXH3 digest of ``data``."""
    h = XXHash.new_xxhash3_64()
    h.update(data)
    return base64.b64encode(h.finalize()).decode()


def _shaped(vid, what: str) -> str:
    """``vid`` when it is a generated S3 version id; ``what`` names where it came from."""
    assert isinstance(vid, str) and vid != "null" and _VERSION_ID.fullmatch(vid), (
        f"{what} carried VersionId {vid!r}, expected a generated version id"
    )
    return vid


def _guarded(undo, *gone_codes: str):
    """Cleanup that runs ``undo``; only the listed codes mean the resource was already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _empty_versioned_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _refused(fn) -> tuple[int, str, str]:
    """``(status, code, message)`` of the refusal ``fn`` raises; success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err.get("Message", "")
    raise AssertionError(f"the request was expected to be refused, yet it returned {out!r}")


def _versions(s3, bucket: str) -> tuple[dict, dict]:
    """``({key: [(version, latest)]}, {key: [(marker, latest)]})`` under the ledger prefix."""
    versions: dict = {}
    markers: dict = {}
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix="ledger/"):
        for v in page.get("Versions", []):
            versions.setdefault(v["Key"], []).append((v["VersionId"], v["IsLatest"]))
        for m in page.get("DeleteMarkers", []):
            markers.setdefault(m["Key"], []).append((m["VersionId"], m["IsLatest"]))
    return versions, markers


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """DeleteObjects whose XXHASH3 header is the digest of its body plus one byte is refused BadDigest
    and lays no delete marker; with the body's true XXH3 a quiet delete answers no entries and leaves
    a latest delete marker on each key while the earlier versions stay readable.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-dx3-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_guarded(lambda b=bucket: _empty_versioned_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    written = {}
    for key, body in _LEDGER.items():
        written[key] = _shaped(s3.put_object(Bucket=bucket, Key=key, Body=body).get("VersionId"), f"PutObject {key!r}")

    batch = {"Objects": [{"Key": k} for k in _LEDGER], "Quiet": True}

    def pad_digest(request, **_kw) -> None:
        # The header carries the XXH3 of the exact body with one extra byte, so only the body differs.
        request.headers.replace_header(_HEADER, _xxh3_b64(bytes(request.body) + b"\n"))

    s3.meta.events.register("before-sign.s3.DeleteObjects", pad_digest, unique_id=f"{CHECK}-pad")
    try:
        got = _refused(lambda: s3.delete_objects(Bucket=bucket, Delete=batch, ChecksumAlgorithm="XXHASH3"))
    finally:
        s3.meta.events.unregister("before-sign.s3.DeleteObjects", unique_id=f"{CHECK}-pad")
    want = (400, "BadDigest", "The XXHASH3 you specified did not match the calculated checksum.")
    assert got == want, f"DeleteObjects with a padded-body XXHASH3 was answered {got!r}, expected {want!r}"

    versions, markers = _versions(s3, bucket)
    assert markers == {}, f"the refused DeleteObjects still laid delete markers: {markers!r}"
    assert versions == {k: [(v, True)] for k, v in written.items()}, (
        f"after the refusal the versions were {versions!r}, expected each written version latest"
    )

    sent: dict = {}

    def observe(request, **_kw) -> None:
        sent["digest"] = request.headers.get(_HEADER)
        sent["body"] = bytes(request.body)

    s3.meta.events.register("before-send.s3.DeleteObjects", observe, unique_id=f"{CHECK}-see")
    try:
        done = s3.delete_objects(Bucket=bucket, Delete=batch, ChecksumAlgorithm="XXHASH3")
    finally:
        s3.meta.events.unregister("before-send.s3.DeleteObjects", unique_id=f"{CHECK}-see")
    digest = sent["digest"].decode() if isinstance(sent["digest"], bytes) else sent["digest"]
    assert digest == _xxh3_b64(sent["body"]), (
        f"the accepted request carried XXHASH3 {digest!r}, not the digest of the body it sent"
    )
    assert "Deleted" not in done and "Errors" not in done, (
        f"a quiet DeleteObjects answered entries: {({k: done.get(k) for k in ('Deleted', 'Errors')})!r}"
    )

    versions, markers = _versions(s3, bucket)
    assert sorted(markers) == sorted(_LEDGER), f"delete markers landed on {sorted(markers)!r}"
    assert all(len(m) == 1 and m[0][1] for m in markers.values()), (
        f"each key should hold one latest delete marker, got {markers!r}"
    )
    for key, held in markers.items():
        _shaped(held[0][0], f"the delete marker on {key!r}")
    assert versions == {k: [(v, False)] for k, v in written.items()}, (
        f"the written versions should survive as non-latest, got {versions!r}"
    )
    for key, body in _LEDGER.items():
        hidden = _refused(lambda k=key: s3.head_object(Bucket=bucket, Key=k))
        assert hidden == (404, "404", "Not Found"), f"HeadObject on deleted {key!r} answered {hidden!r}"
        kept = s3.get_object(Bucket=bucket, Key=key, VersionId=written[key])["Body"].read()
        assert kept == body, f"the earlier version of {key!r} read back {kept!r}, wrote {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
