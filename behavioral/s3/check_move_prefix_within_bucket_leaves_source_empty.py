"""move-prefix-within-bucket-leaves-source-empty."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "move-prefix-within-bucket-leaves-source-empty"
GROUP = "objects"
SERVICES = ["s3"]

#: The seeded set, under the source prefix before the move.
SEEDED = {
    "report-2022-q4.csv": b"id,amount\n1,10\n",
    "report-2023-h1.csv": b"id,amount\n2,20\n",
    "report-2024-q1.csv": b"id,amount\n3,30\n",
    "report-2025-q2.csv": b"id,amount\n4,40\n",
    "notes-2024.txt": b"kept\n",
}
SOURCE = "source/"
DEST = "destination/"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A prefix move is a copy then a delete of each object: the destination holds every object
    with its bytes intact (the server-computed ETag), and the source prefix lists as EMPTY —
    KeyCount 0, no Contents key, IsTruncated false — with every moved key unreadable."""
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)

    # Seed the source prefix and record the server's own ETag for each object.
    source_etags = {}
    for name, body in sorted(SEEDED.items()):
        key = SOURCE + name
        source_etags[name] = s3.put_object(Bucket=bucket, Key=key, Body=body)["ETag"]

    # Cardinality FIRST. A loop over an empty listing passes having asserted nothing, which is the
    # most common way a converted check becomes unfalsifiable.
    listed = _list_keys(s3, bucket, SOURCE)
    assert len(listed) == len(SEEDED), (
        f"seeding should have produced {len(SEEDED)} objects under {SOURCE!r}; the listing found "
        f"{sorted(listed)!r}"
    )
    assert listed == {SOURCE + n for n in SEEDED}, (
        f"the seeded key set is {sorted(listed)!r}, expected {sorted(SOURCE + n for n in SEEDED)!r}"
    )

    # The act: copy every object to the destination prefix, then delete the original.
    for name in sorted(SEEDED):
        s3.copy_object(Bucket=bucket, Key=DEST + name,
                       CopySource={"Bucket": bucket, "Key": SOURCE + name})
    for name in sorted(SEEDED):
        s3.delete_object(Bucket=bucket, Key=SOURCE + name)

    # 1. the destination is complete, and the BYTES survived — compared through the ETag the server
    #    computed for the source, so this is not a check of what we just wrote.
    moved = _poll_until(lambda: _list_keys(s3, bucket, DEST),
                        lambda ks: len(ks) == len(SEEDED), timeout_s=60.0, interval_s=1.0,
                        description=f"{len(SEEDED)} objects under {DEST!r}")
    assert moved == {DEST + n for n in SEEDED}, (
        f"the destination holds {sorted(moved)!r}, expected {sorted(DEST + n for n in SEEDED)!r}"
    )
    for name in sorted(SEEDED):
        head = s3.head_object(Bucket=bucket, Key=DEST + name)
        assert head["ETag"] == source_etags[name], (
            f"{DEST + name!r} has ETag {head['ETag']!r}; the source object's was "
            f"{source_etags[name]!r}, so the copy did not preserve the bytes"
        )
        assert head["ContentLength"] == len(SEEDED[name]), (
            f"{DEST + name!r} reports ContentLength {head['ContentLength']!r}, expected "
            f"{len(SEEDED[name])!r}"
        )

    # 2. the source prefix is EMPTY — the count, the key set, and the ABSENCE of Contents.
    emptied = _poll_until(lambda: s3.list_objects_v2(Bucket=bucket, Prefix=SOURCE),
                          lambda r: r.get("KeyCount") == 0, timeout_s=60.0, interval_s=1.0,
                          description=f"{SOURCE!r} listing reporting KeyCount 0")
    assert emptied["KeyCount"] == 0, (
        f"after the move {SOURCE!r} reports KeyCount {emptied.get('KeyCount')!r}, expected 0"
    )
    assert "Contents" not in emptied, (
        f"an empty prefix listing carries a Contents key holding "
        f"{[o['Key'] for o in emptied.get('Contents') or []]!r}; real AWS OMITS the member entirely, "
        f"and an emulator that returns an empty list has changed the response shape"
    )
    assert emptied.get("IsTruncated") is False, (
        f"an empty listing reports IsTruncated {emptied.get('IsTruncated')!r}, expected False"
    )

    # 3. and the objects are gone from the data plane, not merely from the listing.
    exc = _client_error(lambda: s3.get_object(Bucket=bucket, Key=SOURCE + "report-2022-q4.csv"))
    code = exc.response.get("Error", {}).get("Code")
    message = exc.response.get("Error", {}).get("Message")
    assert code == "NoSuchKey", (
        f"reading a moved-away object returned {code!r}, expected NoSuchKey"
    )
    assert message == "The specified key does not exist.", (
        f"expected the exact NoSuchKey message AWS returns, got {message!r}"
    )


class _UnexpectedSuccess(Exception):
    """The call under test did not raise. Never confusable with an error code."""


def _client_error(fn) -> ClientError:
    """The ClientError fn() raises. Raises if it unexpectedly SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        return exc
    raise _UnexpectedSuccess(
        "the call under test succeeded; real AWS rejects it, so accepting it is the finding"
    )


def _teardown(undo, *not_found: str):
    """Run undo(), where a failed delete raises; only the resource's own not_found codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=1.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _list_keys(s3, bucket: str, prefix: str) -> set:
    """Every key under a prefix, paginated — the sandbox is a shared account."""
    keys = set()
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        keys |= {o["Key"] for o in page.get("Contents") or []}
    return keys


def _make_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-scn-mv-")
    kwargs = {"Bucket": name}
    # us-east-1 is CreateBucket's implicit default region; passing a LocationConstraint for it
    # is rejected.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    def _drop_bucket() -> None:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            stale = ([{"Key": v["Key"], "VersionId": v["VersionId"]}
                      for v in page.get("Versions") or []]
                     + [{"Key": m["Key"], "VersionId": m["VersionId"]}
                        for m in page.get("DeleteMarkers") or []])
            if stale:
                s3.delete_objects(Bucket=name, Delete={"Objects": stale})
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(_drop_bucket, "NoSuchBucket"))
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
