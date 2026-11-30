"""s3-old-buckets-recreated-bucket-lists-a-later-creation-date."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-old-buckets-recreated-bucket-lists-a-later-creation-date"
GROUP = "creation-date-age"
SERVICES = ["s3"]

#: A deleted name can be briefly unavailable for re-creation (OperationAborted); retried to this deadline.
_RECREATE_DEADLINE_S = 300.0


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting a bucket and creating the same name again lists it once, with a CreationDate later than the first.

    A bucket's age is that of its current incarnation, so a recreated name must not inherit the deleted bucket's date.
    The gap between the two incarnations is truly dead: a mutation on the deleted name fails too.
    """
    region = _regional(ctx)
    s3 = ctx.client("s3", region=region)
    # region-pinned: ListBuckets is account-global, and the us-east-1 endpoint is the view whose
    # CreationDate is the create time.
    east = ctx.client("s3", region="us-east-1")
    name = ctx.unique_name("sim2real-scn-oldb-rc-")

    _create(s3, name, region)
    created_at = time.monotonic()
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    first = _poll(lambda: _listed(east, name), lambda e: len(e) == 1, timeout_s=60.0,
                  description=f"{name!r} lists once after its first create")
    d1 = first[0]["CreationDate"]

    s3.delete_bucket(Bucket=name)
    _poll(lambda: _head_state(s3, name), lambda c: c != "present", timeout_s=120.0,
          description=f"HeadBucket on {name!r} stops answering 200 after the delete")
    gone = _error(lambda: s3.head_bucket(Bucket=name))
    assert gone == ("404", "Not Found", 404), (
        f"HeadBucket on the deleted bucket must be a bodiless 404; got {gone!r}"
    )
    dead = _error(lambda: s3.delete_bucket(Bucket=name))
    assert dead == ("NoSuchBucket", "The specified bucket does not exist", 404), (
        f"a second DeleteBucket on the already-deleted {name!r} must still answer NoSuchBucket/404; got {dead!r}"
    )
    _poll(lambda: _listed(east, name), lambda e: e == [], timeout_s=120.0,
          description=f"{name!r} leaves the listing after the delete")

    # fixed-wait: CreationDate has one-second resolution, so the two creates must be two seconds apart.
    while time.monotonic() - created_at < 2.0:
        time.sleep(0.25)
    _recreate(s3, name, region)

    second = _poll(lambda: _listed(east, name), lambda e: len(e) == 1 and e[0]["CreationDate"] != d1,
                   timeout_s=120.0, description=f"{name!r} lists once with a new CreationDate")
    d2 = second[0]["CreationDate"]
    assert d2 > d1, (
        f"the recreated bucket must list a CreationDate after the deleted one's: first {d1!r}, "
        f"second {d2!r}"
    )
    head = s3.head_bucket(Bucket=name)
    assert head.get("BucketRegion") == region, (
        f"the recreated bucket must be homed in {region!r}; HeadBucket reports "
        f"{head.get('BucketRegion')!r}"
    )


def _regional(ctx) -> str:
    """A non-us-east-1 region: ctx.region, or us-west-2 when ctx.region is us-east-1."""
    # region-pinned: us-west-2 is the regional view a us-east-1 run pairs with the global one.
    return ctx.region if ctx.region != "us-east-1" else "us-west-2"


def _create(s3, name: str, region: str) -> None:
    """Create `name` homed in `region` (always a regional endpoint here), tagged."""
    s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": region})
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})


def _recreate(s3, name: str, region: str) -> None:
    """Create `name` again, retrying only OperationAborted while the deleted name is released."""
    deadline = time.monotonic() + _RECREATE_DEADLINE_S
    while True:
        try:
            _create(s3, name, region)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "OperationAborted" or time.monotonic() >= deadline:
                raise
        time.sleep(5.0)


def _listed(s3, name: str) -> list[dict]:
    """The ListBuckets entries whose name is exactly `name` (Prefix narrows, equality decides)."""
    out: list[dict] = []
    params = {"Prefix": name, "MaxBuckets": 1000}
    while True:
        resp = s3.list_buckets(**params)
        out += [b for b in resp.get("Buckets") or [] if b["Name"] == name]
        token = resp.get("ContinuationToken")
        if not token:
            return out
        params["ContinuationToken"] = token


def _head_state(s3, name: str) -> str:
    """'present' while HeadBucket on `name` answers 200, else the error code it answers with."""
    try:
        s3.head_bucket(Bucket=name)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "present"


def _error(fn) -> tuple:
    """(code, message, HTTP status) of the ClientError fn() raises; raises AssertionError on success."""
    try:
        fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["Error"].get("Message"),
                exc.response["ResponseMetadata"]["HTTPStatusCode"])
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; raise unless already gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result, or fail quoting the last one."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
