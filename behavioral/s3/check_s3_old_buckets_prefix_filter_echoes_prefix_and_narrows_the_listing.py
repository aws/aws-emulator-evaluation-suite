"""s3-old-buckets-prefix-filter-echoes-prefix-and-narrows-the-listing."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3-old-buckets-prefix-filter-echoes-prefix-and-narrows-the-listing"
GROUP = "list-buckets-prefix"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListBuckets(Prefix=p) returns only names starting with p (not substring matches) and echoes p;
    a prefix matching nothing returns an empty Buckets list, still echoing p, with no token."""
    s3 = ctx.client("s3", region="us-east-1")
    tok = ctx.unique_name("sim2real-scn-oldb-px-")
    region = _regional(ctx)
    inside = sorted(_new_bucket(ctx, f"{tok}-in{i}", region, exact=True) for i in range(2))
    # Same token, but the token is in the MIDDLE of the name: a substring filter would keep it.
    outside = _new_bucket(ctx, f"sim2real-scn-oldb-pz-{tok[-12:]}-in", region, exact=True)

    resp = _poll(lambda: s3.list_buckets(Prefix=f"{tok}-in"),
                 lambda r: len(r.get("Buckets") or []) >= 2, timeout_s=60.0,
                 description="the two prefixed buckets list")
    names = [b["Name"] for b in resp["Buckets"]]
    assert names == inside, f"Prefix must select exactly {inside!r}; got {names!r}"
    assert outside not in names, f"{outside!r} contains the token but does not START with the prefix"
    assert resp.get("Prefix") == f"{tok}-in", f"the response must echo the prefix; got {resp.get('Prefix')!r}"

    absent = ctx.unique_name("sim2real-scn-oldb-none-")
    empty = s3.list_buckets(Prefix=absent)
    assert "Buckets" in empty and empty["Buckets"] == [], (
        f"a prefix matching nothing must return an empty Buckets list, present; got "
        f"{ {k: v for k, v in empty.items() if k != 'ResponseMetadata'}!r}"
    )
    assert empty.get("Prefix") == absent, f"the empty listing must still echo the prefix; got {empty.get('Prefix')!r}"
    assert "ContinuationToken" not in empty, f"an empty listing has nothing to continue; got {empty.get('ContinuationToken')!r}"


def _regional(ctx) -> str:
    """A non-us-east-1 region: ctx.region, or us-west-2 when ctx.region is us-east-1."""
    return ctx.region if ctx.region != "us-east-1" else "us-west-2"


def _new_bucket(ctx, prefix_or_name: str, region: str, *, exact: bool = False) -> str:
    """Create a bucket homed in `region` and register its teardown immediately."""
    name = prefix_or_name if exact else ctx.unique_name(prefix_or_name)
    s3 = ctx.client("s3", region=region)
    params = {"Bucket": name}
    if region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket;
    raise on any failure but NoSuchBucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


def _list_all(s3, **kwargs) -> list[dict]:
    """Every bucket entry, following ContinuationToken. MaxBuckets is what turns the token on."""
    out: list[dict] = []
    params = {"MaxBuckets": 1000, **kwargs}
    while True:
        resp = s3.list_buckets(**params)
        out += resp.get("Buckets") or []
        token = resp.get("ContinuationToken")
        if not token:
            return out
        params["ContinuationToken"] = token


def _dates(s3, prefix: str) -> dict[str, object]:
    """name -> CreationDate for every bucket under `prefix`, as this endpoint reports it."""
    return {b["Name"]: b["CreationDate"] for b in _list_all(s3, Prefix=prefix)}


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


def _error(fn) -> tuple[str, int]:
    """(code, HTTP status) of the ClientError fn() raises; fails when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
