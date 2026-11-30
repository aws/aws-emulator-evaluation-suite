"""directory-bucket-delete-is-final-and-a-recreated-name-starts-empty."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-delete-is-final-and-a-recreated-name-starts-empty"
GROUP = "lifecycle"
SERVICES = ["s3"]

# A directory bucket names the Availability Zone ID it lives in; these are zones that serve
# S3 Express One Zone in each Region.
_EXPRESS_ZONE = {
    "us-east-1": "use1-az4",
    "us-east-2": "use2-az1",
    "us-west-2": "usw2-az1",
    "eu-west-1": "euw1-az1",
    "eu-central-1": "euc1-az1",
    "ap-northeast-1": "apne1-az4",
}

# The longest a re-created name is waited for: to leave and re-enter the listing, and to be
# served by its zonal endpoint. A target that serves it at once never waits.
_SETTLE_BOUND_S = 120.0


def _bucket_api(ctx):
    """Client for bucket-level calls, which a directory bucket serves without a session."""
    return ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {out!r}")


def _make_bucket(api, name, zone):
    api.create_bucket(
        Bucket=name,
        CreateBucketConfiguration={
            "Location": {"Type": "AvailabilityZone", "Name": zone},
            "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
        },
    )


def _drop_bucket(api, name):
    try:
        api.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_object(client, name, key):
    """Deletes through the client that wrote the key; a session on a deleted namesake would miss it."""
    try:
        client.delete_object(Bucket=name, Key=key)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _listed(api, name):
    pages = api.get_paginator("list_directory_buckets").paginate()
    return any(b["Name"] == name for page in pages for b in page.get("Buckets", []))


def _until(ctx, pred, what):
    left = ctx.time_left()
    budget_s = _SETTLE_BOUND_S if left is None else min(_SETTLE_BOUND_S, max(10.0, (left - 60.0) / 3))
    deadline = time.monotonic() + budget_s
    while True:
        if pred():
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {budget_s:.0f}s waiting until {what}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data", "plane:control")
def run(ctx) -> None:
    """A deleted directory bucket refuses writes with NoSuchBucket, and a bucket made again under the
    same name starts with no objects and then stores and lists a new one.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/directory-bucket-delete.html
    """
    zone = _EXPRESS_ZONE.get(ctx.region)
    assert zone, f"no S3 Express One Zone zone ID known for region {ctx.region!r}"
    api = _bucket_api(ctx)
    name = f"{ctx.unique_name('sim2real-dbfinal-')}--{zone}--x-s3"
    key = "kept/first-generation.txt"
    body = b"stored before the bucket was deleted"

    _make_bucket(api, name, zone)
    ctx.on_cleanup(lambda: _drop_bucket(api, name))
    first = ctx.client("s3")
    first.put_object(Bucket=name, Key=key, Body=body)
    ctx.on_cleanup(lambda: _drop_object(first, name, key))
    read = first.get_object(Bucket=name, Key=key)["Body"].read()
    assert read == body, f"the object read back as {read!r}, expected {body!r}"

    first.delete_object(Bucket=name, Key=key)
    api.delete_bucket(Bucket=name)

    write_code, write_message = _refusal(lambda: ctx.client("s3").put_object(Bucket=name, Key=key, Body=body))
    assert write_code == "NoSuchBucket", f"a write to the deleted bucket answered code {write_code!r}"
    assert write_message == "The specified bucket does not exist.", (
        f"a write to the deleted bucket answered message {write_message!r}"
    )

    # The name is taken again only once the deleted bucket has left the listing.
    _until(ctx, lambda: not _listed(api, name), "ListDirectoryBuckets stops listing the bucket")
    _make_bucket(api, name, zone)
    _until(ctx, lambda: _listed(api, name), "ListDirectoryBuckets lists the re-created bucket")

    # A client that never held a session on the deleted bucket opens one on its namesake.
    second = ctx.client("s3", config=Config(connect_timeout=30))
    served = {}

    def _serves():
        try:
            served["listing"] = second.list_objects_v2(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise
            return False
        return True

    # The zonal endpoint may take a moment to serve a bucket made again under a deleted name.
    _until(ctx, _serves, "the re-created bucket serves ListObjectsV2")
    listing = served["listing"]
    assert listing.get("KeyCount") == 0 and "Contents" not in listing, (
        f"the re-created bucket listed objects {listing.get('Contents')!r} "
        f"(KeyCount {listing.get('KeyCount')!r}); expected it to start empty"
    )
    missing_code, missing_message = _refusal(lambda: second.get_object(Bucket=name, Key=key))
    assert missing_code == "NoSuchKey", f"reading the deleted bucket's key answered code {missing_code!r}"
    assert missing_message == "The specified key does not exist.", (
        f"reading the deleted bucket's key answered message {missing_message!r}"
    )

    fresh_key = "kept/second-generation.txt"
    fresh_body = b"stored in the bucket made again under the same name"
    second.put_object(Bucket=name, Key=fresh_key, Body=fresh_body)
    ctx.on_cleanup(lambda: _drop_object(second, name, fresh_key))
    keys = [o["Key"] for o in second.list_objects_v2(Bucket=name)["Contents"]]
    assert keys == [fresh_key], f"after one write the re-created bucket listed {keys!r}, expected {[fresh_key]!r}"
    stored = second.get_object(Bucket=name, Key=fresh_key)["Body"].read()
    assert stored == fresh_body, f"the new object read back as {stored!r}, expected {fresh_body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
