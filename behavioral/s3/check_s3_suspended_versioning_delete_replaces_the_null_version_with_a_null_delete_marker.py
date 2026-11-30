"""s3-suspended-versioning-delete-replaces-the-null-version-with-a-null-delete-marker."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-suspended-versioning-delete-replaces-the-null-version-with-a-null-delete-marker"
GROUP = "objects"
SERVICES = ["s3"]


_KEY = "samplefile.txt"
_ENABLED_BODY = b"Hello, this is a sample text file!"
_NULL_BODY = b"Hello, this is the rewritten sample text file!"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """With versioning Suspended, a DeleteObject replaces the null version with a delete marker whose
    version id is "null", so its bytes are gone for good while a version from the Enabled era survives.
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/DeletingObjectsfromVersioningSuspendedBuckets.html
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, "sim2real-susdel-")
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    kept = s3.put_object(Bucket=bucket, Key=_KEY, Body=_ENABLED_BODY)["VersionId"]
    assert kept not in (None, "null"), f"an Enabled-era write must get a real version id; got {kept!r}"

    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Suspended"})
    _poll_until(lambda: s3.get_bucket_versioning(Bucket=bucket).get("Status"),
                lambda s: s == "Suspended", timeout_s=60.0, description="versioning reads Suspended")
    put = s3.put_object(Bucket=bucket, Key=_KEY, Body=_NULL_BODY)
    assert put.get("VersionId") is None, (
        f"a Suspended-era write is the null version and returns no VersionId; got {put.get('VersionId')!r}"
    )
    null_bytes = s3.get_object(Bucket=bucket, Key=_KEY, VersionId="null")["Body"].read()
    assert null_bytes == _NULL_BODY, f"the null version must hold the rewrite; got {null_bytes!r}"

    deleted = s3.delete_object(Bucket=bucket, Key=_KEY)
    assert (deleted.get("DeleteMarker"), deleted.get("VersionId")) == (True, "null"), (
        f"a delete under Suspended must write a delete marker with version id 'null'; got "
        f"{(deleted.get('DeleteMarker'), deleted.get('VersionId'))!r}"
    )

    listing = s3.list_object_versions(Bucket=bucket, Prefix=_KEY)
    versions = [(v["VersionId"], v["IsLatest"]) for v in listing.get("Versions") or []]
    markers = [(m["VersionId"], m["IsLatest"]) for m in listing.get("DeleteMarkers") or []]
    assert (versions, markers) == ([(kept, False)], [("null", True)]), (
        f"the null version must be replaced by the null marker and only the Enabled-era version "
        f"remain; versions={versions!r}, markers={markers!r}"
    )

    current = _rejection(lambda: s3.get_object(Bucket=bucket, Key=_KEY))
    assert current == ("NoSuchKey", "The specified key does not exist."), (
        f"the key behind the null delete marker must read NoSuchKey; got {current!r}"
    )
    by_null = _rejection(lambda: s3.get_object(Bucket=bucket, Key=_KEY, VersionId="null"))
    assert by_null == ("MethodNotAllowed", "The specified method is not allowed against this resource."), (
        f"version id 'null' now names the delete marker, so a GET of it must be MethodNotAllowed; "
        f"got {by_null!r}"
    )
    survivor = s3.get_object(Bucket=bucket, Key=_KEY, VersionId=kept)["Body"].read()
    assert survivor == _ENABLED_BODY, f"the Enabled-era version must keep its bytes; got {survivor!r}"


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
