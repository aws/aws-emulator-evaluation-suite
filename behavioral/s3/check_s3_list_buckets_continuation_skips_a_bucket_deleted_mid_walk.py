"""s3-list-buckets-continuation-skips-a-bucket-deleted-mid-walk."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-list-buckets-continuation-skips-a-bucket-deleted-mid-walk"
GROUP = "bucket-inventory"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A ListBuckets continuation token issued before a bucket is deleted resumes past it: the next page
    holds only the survivors, and the deleted bucket answers GetBucketEncryption with NoSuchBucket.
    """
    s3 = ctx.client("s3")
    tok = ctx.unique_name("sim2real-lbdel-")
    names = [_new_named_bucket(ctx, s3, f"{tok}-{s}") for s in ("a", "b", "c", "d")]
    _poll_until(lambda: _names(s3.list_buckets(Prefix=tok)), lambda got: got == names,
                timeout_s=60.0, description="all four buckets list under the prefix")

    page1 = s3.list_buckets(Prefix=tok, MaxBuckets=2)
    assert _names(page1) == names[:2] and page1.get("ContinuationToken"), (
        f"page 1 must hold the first two buckets and a token; got {_names(page1)!r}, "
        f"token present={bool(page1.get('ContinuationToken'))}"
    )

    gone = names[2]
    s3.delete_bucket(Bucket=gone)
    survivors = [names[0], names[1], names[3]]
    _poll_until(lambda: _names(s3.list_buckets(Prefix=tok)), lambda got: got == survivors,
                timeout_s=120.0, description="the deleted bucket leaves the prefix listing")

    page2 = s3.list_buckets(Prefix=tok, MaxBuckets=2, ContinuationToken=page1["ContinuationToken"])
    assert _names(page2) == [names[3]], (
        f"the continuation must resume past the deleted bucket to the one survivor; got {_names(page2)!r}"
    )
    assert "ContinuationToken" not in page2, (
        f"the last page must carry no token; got {page2.get('ContinuationToken')!r}"
    )
    refused = _rejection(lambda: s3.get_bucket_encryption(Bucket=gone))
    assert refused == ("NoSuchBucket", "The specified bucket does not exist"), (
        f"a bucket deleted mid-walk must answer NoSuchBucket; got {refused!r}"
    )


def _names(resp) -> list[str]:
    """Bucket names of one ListBuckets page, in the order returned."""
    return [b["Name"] for b in resp.get("Buckets") or []]


def _new_named_bucket(ctx, s3, name: str) -> str:
    """Create bucket `name` in the check's region and register its teardown at once."""
    params = {"Bucket": name}
    # us-east-1 is the one region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real-check", "Value": CHECK}]})
    return name


def _new_bucket(ctx, prefix: str, region: str | None = None, **create_kw) -> str:
    """A uniquely-named, tagged bucket whose version-aware teardown is registered at once."""
    region = region or ctx.region
    s3 = ctx.client("s3", region=region)
    name = ctx.unique_name(prefix)
    params = {"Bucket": name, **create_kw}
    # us-east-1 is the one region whose CreateBucket takes no LocationConstraint.
    if region != "us-east-1" and "CreateBucketConfiguration" not in params:
        params["CreateBucketConfiguration"] = {"LocationConstraint": region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real-check", "Value": CHECK}]})
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; raises unless already gone."""
    from botocore.exceptions import ClientError

    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s) in {bucket}: {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise



def _rejection(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call succeeded where real AWS rejects it; it returned {result!r}")



def _poll_until(probe, predicate, *, timeout_s: float = 120.0, interval_s: float = 2.0,
                description: str = "condition"):
    """Return the first probe() result satisfying predicate; raise naming the last one on timeout."""
    import time

    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s; last result: {last!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
