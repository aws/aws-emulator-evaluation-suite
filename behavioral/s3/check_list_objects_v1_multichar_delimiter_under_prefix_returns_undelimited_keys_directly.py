"""list-objects-v1-multichar-delimiter-under-prefix-returns-undelimited-keys-directly."""

from __future__ import annotations

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "list-objects-v1-multichar-delimiter-under-prefix-returns-undelimited-keys-directly"
GROUP = "listing"
SERVICES = ["s3"]

_PREFIX = "logs/"
_DELIM = "--"
# Keys under the prefix whose remainder holds no "--": returned as they are, even with "-" or "/".
_DIRECT = {"logs/a-b.txt", "logs/plain", "logs/x/y-z"}
# Keys whose remainder holds "--": each rolls up to the prefix through its first "--".
_ROLLED = {
    "logs/--lead": "logs/--",
    "logs/a--b/1.txt": "logs/a--",
    "logs/a--c": "logs/a--",
    "logs/q--r--s": "logs/q--",
}
_OUTSIDE = {"other--z", "logsx/y"}


def _wipe(s3, bucket: str) -> None:
    """Delete every object, then the bucket; NoSuchBucket means it is already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            batch = [{"Key": o["Key"]} for o in page.get("Contents") or []]
            if batch:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": batch}).get("Errors")
                if failed:
                    raise AssertionError(f"DeleteObjects left {failed!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _v1_listing(s3, bucket: str) -> tuple[list[str], list[str], dict]:
    """Every key and common prefix ListObjects returns for the prefix and delimiter, across pages."""
    keys: list[str] = []
    rolled: list[str] = []
    first: dict = {}
    for page in s3.get_paginator("list_objects").paginate(
        Bucket=bucket, Prefix=_PREFIX, Delimiter=_DELIM
    ):
        first = first or page
        keys += [o["Key"] for o in page.get("Contents") or []]
        rolled += [p["Prefix"] for p in page.get("CommonPrefixes") or []]
    return keys, rolled, first


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListObjects with a prefix and a two-character delimiter returns each key whose remainder
    lacks the whole delimiter directly, and groups the rest by their first delimiter occurrence.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjects.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-delimlist-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _wipe(s3, bucket))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    for key in sorted(_DIRECT | set(_ROLLED) | _OUTSIDE):
        s3.put_object(Bucket=bucket, Key=key, Body=key.encode())

    keys, rolled, first = _v1_listing(s3, bucket)
    assert first.get("Prefix") == _PREFIX, f"Prefix echoed {first.get('Prefix')!r}"
    assert first.get("Delimiter") == _DELIM, f"Delimiter echoed {first.get('Delimiter')!r}"
    assert sorted(keys) == sorted(_DIRECT), (
        f"keys returned directly were {sorted(keys)!r}; expected {sorted(_DIRECT)!r}"
    )
    assert len(keys) == len(set(keys)), f"a key was returned twice: {keys!r}"
    want_rolled = sorted(set(_ROLLED.values()))
    assert sorted(rolled) == want_rolled, (
        f"CommonPrefixes were {sorted(rolled)!r}; expected {want_rolled!r}"
    )
    assert len(rolled) == len(set(rolled)), f"a common prefix repeated: {rolled!r}"

    # Each direct key is readable as listed, and each rolled-up key is stored though not listed.
    for key in sorted(_DIRECT | set(_ROLLED)):
        body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        assert body == key.encode(), f"{key!r} read back {body!r}"

    v2 = s3.list_objects_v2(Bucket=bucket, Prefix=_PREFIX, Delimiter=_DELIM)
    v2_keys = sorted(o["Key"] for o in v2.get("Contents") or [])
    v2_rolled = sorted(p["Prefix"] for p in v2.get("CommonPrefixes") or [])
    assert (v2_keys, v2_rolled) == (sorted(keys), sorted(rolled)), (
        f"ListObjectsV2 grouped {(v2_keys, v2_rolled)!r}; ListObjects {(sorted(keys), sorted(rolled))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
