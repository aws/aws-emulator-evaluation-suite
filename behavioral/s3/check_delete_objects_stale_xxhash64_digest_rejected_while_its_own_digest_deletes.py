"""delete-objects-stale-xxhash64-digest-rejected-while-its-own-digest-deletes."""
from __future__ import annotations

import base64

from awscrt.checksums import XXHash
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-objects-stale-xxhash64-digest-rejected-while-its-own-digest-deletes"
GROUP = "checksums"
SERVICES = ["s3"]

_HEADER = "x-amz-checksum-xxhash64"
_SEEDS = {
    "inbox/2024-q1.json": b'{"quarter": 1, "rows": 118}\n',
    "inbox/2024-q2.json": b'{"quarter": 2, "rows": 96}\n',
    "inbox/2024-q3.json": b'{"quarter": 3, "rows": 141}\n',
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _xxhash64_b64(data: bytes) -> str:
    return base64.b64encode(XXHash.compute_xxhash64(data)).decode()


def _stamp(s3, digest_of):
    """Before signing, replace the request's XXHASH64 header with ``digest_of(body)``."""

    def handler(request, **_):
        body = request.body if isinstance(request.body, bytes) else request.body.encode()
        del request.headers[_HEADER]
        request.headers[_HEADER] = digest_of(body)

    s3.meta.events.register("before-sign.s3.DeleteObjects", handler, unique_id=CHECK)
    return lambda: s3.meta.events.unregister("before-sign.s3.DeleteObjects", unique_id=CHECK)


def _delete(s3, bucket: str, keys: list[str]) -> dict:
    return s3.delete_objects(
        Bucket=bucket,
        Delete={"Objects": [{"Key": k} for k in keys]},
        ChecksumAlgorithm="XXHASH64",
    )


def _refusal(fn) -> tuple[str, str, int]:
    """(code, message, HTTP status) of the refusal ``fn`` raises; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _listed(s3, bucket: str) -> set[str]:
    keys: set[str] = set()
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="inbox/"):
        keys.update(obj["Key"] for obj in page.get("Contents", []))
    return keys


def _empty_and_delete(s3, bucket: str) -> None:
    left = sorted(_listed(s3, bucket))
    if left:
        s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": k} for k in left]})
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """DeleteObjects validates an XXHASH64 request digest: a digest of other bytes is BadDigest and
    deletes nothing, while a digest computed over the sent document deletes exactly its keys.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xxh64del-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    for key, body in _SEEDS.items():
        s3.put_object(Bucket=bucket, Key=key, Body=body)
    first, *rest = sorted(_SEEDS)

    unhook = _stamp(s3, _xxhash64_b64)
    try:
        control = _delete(s3, bucket, [first])
    finally:
        unhook()
    assert [d["Key"] for d in control.get("Deleted", [])] == [first], (
        f"a delete carrying its own XXHASH64 digest reported Deleted {control.get('Deleted')!r}"
    )
    assert _listed(s3, bucket) == set(rest), f"after the control delete the prefix lists {_listed(s3, bucket)!r}"

    stale = _xxhash64_b64(b"<Delete><Object><Key>some other document</Key></Object></Delete>")
    unhook = _stamp(s3, lambda _body: stale)
    try:
        got = _refusal(lambda: _delete(s3, bucket, rest))
    finally:
        unhook()
    want = ("BadDigest", "The XXHASH64 you specified did not match the calculated checksum.", 400)
    assert got == want, f"a DeleteObjects with a stale XXHASH64 digest answered {got!r}, expected {want!r}"
    assert _listed(s3, bucket) == set(rest), (
        f"the refused delete changed the listing to {sorted(_listed(s3, bucket))!r}, expected {rest!r}"
    )
    for key in rest:
        held = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        assert held == _SEEDS[key], f"{key} reads {held!r} after the refused delete, expected {_SEEDS[key]!r}"

    done = _delete(s3, bucket, rest)
    assert sorted(d["Key"] for d in done.get("Deleted", [])) == rest, (
        f"the same delete with the SDK's XXHASH64 digest reported Deleted {done.get('Deleted')!r}"
    )
    assert done.get("Errors", []) == [], f"the accepted delete reported Errors {done.get('Errors')!r}"
    assert _listed(s3, bucket) == set(), f"the prefix still lists {sorted(_listed(s3, bucket))!r}"
    gone = _refusal(lambda: s3.head_object(Bucket=bucket, Key=rest[0]))
    assert gone == ("404", "Not Found", 404), f"HeadObject on a deleted key answered {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
