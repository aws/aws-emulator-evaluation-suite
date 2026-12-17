"""delete-objects-xxhash64-header-holding-an-xxh3-digest-rejected-then-version-delete-reverts-latest."""

from __future__ import annotations

import base64
import re

from awscrt.checksums import XXHash
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-objects-xxhash64-header-holding-an-xxh3-digest-rejected-then-version-delete-reverts-latest"
GROUP = "data_integrity"
SERVICES = ["s3"]

_KEY = "config/settings.json"
_FIRST = b'{"mode": "stable", "rev": 1}'
_SECOND = b'{"mode": "canary", "rev": 2}'
_HEADER = "x-amz-checksum-xxhash64"
_VERSION_ID = re.compile(r"[A-Za-z0-9._-]{16,}")


def _b64(h) -> str:
    return base64.b64encode(h.finalize()).decode()


def _xxh64(data: bytes) -> str:
    h = XXHash.new_xxhash64()
    h.update(data)
    return _b64(h)


def _xxh3(data: bytes) -> str:
    h = XXHash.new_xxhash3_64()
    h.update(data)
    return _b64(h)


def _version_id(out: dict) -> str:
    """The ``VersionId`` a write to a versioning-enabled bucket answered, checked for its shape."""
    vid = out.get("VersionId")
    assert isinstance(vid, str) and vid != "null" and _VERSION_ID.fullmatch(vid), (
        f"a write to a versioning-enabled bucket answered VersionId {vid!r}, expected a generated version id"
    )
    return vid


def _undo_unless_gone(undo, *missing: str):
    """Teardown that swallows only the resource's not-found codes."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _destroy(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _refusal(fn) -> tuple[int, str, str]:
    """``(status, code, message)`` of the refusal; an accepted call fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was meant to be refused but answered {out!r}")


def _history(s3, bucket: str) -> tuple[list, list]:
    """``(versions, markers)`` of ``_KEY`` as ``(VersionId, IsLatest)`` pairs, sorted."""
    versions, markers = [], []
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=_KEY):
        versions += [(v["VersionId"], v["IsLatest"]) for v in page.get("Versions", []) if v["Key"] == _KEY]
        markers += [(m["VersionId"], m["IsLatest"]) for m in page.get("DeleteMarkers", []) if m["Key"] == _KEY]
    return sorted(versions), sorted(markers)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A DeleteObjects XXHASH64 header holding the body's XXH3 digest is refused BadDigest; with the true
    XXH64 a delete naming the current VersionId removes it for good, so the older version is latest again.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-dx64-")
    cfg = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        cfg["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**cfg)
    ctx.on_cleanup(_undo_unless_gone(lambda b=bucket: _destroy(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    old = _version_id(s3.put_object(Bucket=bucket, Key=_KEY, Body=_FIRST))
    new = _version_id(s3.put_object(Bucket=bucket, Key=_KEY, Body=_SECOND))
    assert old != new, "two writes to a versioned key answered the same VersionId"
    batch = {"Objects": [{"Key": _KEY, "VersionId": new}]}

    def other_algorithm(request, **_kw) -> None:
        # Same 8-byte width as XXH64, computed with XXH3 over the very body sent.
        request.headers.replace_header(_HEADER, _xxh3(bytes(request.body)))

    s3.meta.events.register("before-sign.s3.DeleteObjects", other_algorithm, unique_id=f"{CHECK}-alg")
    try:
        got = _refusal(lambda: s3.delete_objects(Bucket=bucket, Delete=batch, ChecksumAlgorithm="XXHASH64"))
    finally:
        s3.meta.events.unregister("before-sign.s3.DeleteObjects", unique_id=f"{CHECK}-alg")
    want = (400, "BadDigest", "The XXHASH64 you specified did not match the calculated checksum.")
    assert got == want, f"an XXH3 digest under the XXHASH64 header was answered {got!r}, expected {want!r}"
    assert _history(s3, bucket) == (sorted([(old, False), (new, True)]), []), (
        f"after the refusal the key's history was {_history(s3, bucket)!r}"
    )

    sent: dict = {}

    def record(request, **_kw) -> None:
        sent["digest"] = request.headers.get(_HEADER)
        sent["body"] = bytes(request.body)

    s3.meta.events.register("before-send.s3.DeleteObjects", record, unique_id=f"{CHECK}-rec")
    try:
        done = s3.delete_objects(Bucket=bucket, Delete=batch, ChecksumAlgorithm="XXHASH64")
    finally:
        s3.meta.events.unregister("before-send.s3.DeleteObjects", unique_id=f"{CHECK}-rec")
    digest = sent["digest"].decode() if isinstance(sent["digest"], bytes) else sent["digest"]
    assert digest == _xxh64(sent["body"]), f"the accepted request carried XXHASH64 {digest!r}, not its body's XXH64"
    entries = done.get("Deleted", [])
    assert [(d["Key"], d.get("VersionId"), d.get("DeleteMarker")) for d in entries] == [(_KEY, new, None)], (
        f"the version delete reported {entries!r}, expected one entry for the deleted version, no marker"
    )
    assert "Errors" not in done, f"the version delete reported Errors {done['Errors']!r}"

    assert _history(s3, bucket) == ([(old, True)], []), (
        f"after the version delete the key's history was {_history(s3, bucket)!r}"
    )
    current = s3.get_object(Bucket=bucket, Key=_KEY)
    assert (current["VersionId"], current["Body"].read()) == (old, _FIRST), (
        "the unversioned read should serve the first version again"
    )
    gone = _refusal(lambda: s3.get_object(Bucket=bucket, Key=_KEY, VersionId=new))
    assert gone == (404, "NoSuchVersion", "The specified version does not exist."), f"reading the deleted version answered {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
