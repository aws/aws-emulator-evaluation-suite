"""s3-prefix-scoped-deny-refuses-a-tenant-reseed-and-adds-no-version."""

from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "s3-prefix-scoped-deny-refuses-a-tenant-reseed-and-adds-no-version"
GROUP = "bucket-policy"
SERVICES = ["s3"]


_TENANTS = ("onyx-test", "demo-tenant")
_INDEX = b"<!DOCTYPE html><html><body><h1>Welcome</h1></body></html>"


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A bucket-policy Deny on PutObject scoped to one tenant prefix refuses the owner's re-seed there
    with an explicit-deny AccessDenied and adds no version, while the other tenant's re-seed succeeds.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, "sim2real-tenant-")
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    keys = {t: f"{t}/index.html" for t in _TENANTS}
    for key in keys.values():
        s3.put_object(Bucket=bucket, Key=key, Body=_INDEX, ContentType="text/html")

    denied_prefix = _TENANTS[1]
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [{
        "Sid": "FreezeTenant", "Effect": "Deny", "Principal": {"AWS": "*"}, "Action": "s3:PutObject",
        "Resource": f"arn:aws:s3:::{bucket}/{denied_prefix}/*"}]}))
    probe = f"{denied_prefix}/probe.txt"
    _poll_until(lambda: _outcome(lambda: s3.put_object(Bucket=bucket, Key=probe, Body=b"p")),
                lambda o: o == "AccessDenied", timeout_s=120.0,
                description="the prefix-scoped deny takes effect")

    caller = _caller_arn(ctx)
    key = keys[denied_prefix]
    got = _rejection(lambda: s3.put_object(Bucket=bucket, Key=key, Body=_INDEX, ContentType="text/html"))
    assert got == ("AccessDenied", (
        f"User: {caller} is not authorized to perform: s3:PutObject on resource: "
        f"\"arn:aws:s3:::{bucket}/{key}\" with an explicit deny in a resource-based policy"
    )), f"the re-seed under the denied prefix must be an explicit-deny AccessDenied; got {got!r}"
    s3.put_object(Bucket=bucket, Key=keys[_TENANTS[0]], Body=_INDEX, ContentType="text/html")
    counts = {k: _version_count(s3, bucket, k) for k in keys.values()}
    assert counts == {keys[_TENANTS[0]]: 2, key: 1}, (
        f"only the allowed tenant may gain a version; versions per key are {counts!r}"
    )

    s3.delete_bucket_policy(Bucket=bucket)
    _poll_until(lambda: _outcome(lambda: s3.put_object(Bucket=bucket, Key=key, Body=_INDEX,
                                                       ContentType="text/html")),
                lambda o: o == "OK", timeout_s=120.0,
                description="the re-seed succeeds once the deny is removed")
    restored = _version_count(s3, bucket, key)
    assert restored == 2, (
        f"the one accepted re-seed after the deny is lifted must add exactly one version; got {restored}"
    )


def _version_count(s3, bucket: str, key: str) -> int:
    """Number of stored versions of exactly `key`."""
    versions = s3.list_object_versions(Bucket=bucket, Prefix=key).get("Versions") or []
    return sum(1 for v in versions if v["Key"] == key)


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



def _outcome(fn) -> str:
    """"OK" when fn() succeeds, else the AWS error code it raised: the probe for a bounded poll."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "OK"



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



def _caller_arn(ctx) -> str:
    """The calling identity's ARN, read live from STS (never a literal)."""
    return ctx.client("sts").get_caller_identity()["Arn"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
