"""s3-object-tag-set-returns-to-its-upload-tags-once-the-added-keys-are-removed."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-object-tag-set-returns-to-its-upload-tags-once-the-added-keys-are-removed"
GROUP = "object-tagging"
SERVICES = ["s3"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_then_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed}).get("Errors")
            if errors:
                raise RuntimeError(f"{len(errors)} object(s) survived DeleteObjects: {errors[:3]!r}")
    s3.delete_bucket(Bucket=bucket)


def _tag_map(s3, bucket: str, key: str) -> dict:
    return {t["Key"]: t["Value"] for t in s3.get_object_tagging(Bucket=bucket, Key=key)["TagSet"]}


def _tag_count(s3, bucket: str, key: str):
    """The x-amz-tagging-count GetObject reports, or None when the header is absent."""
    resp = s3.get_object(Bucket=bucket, Key=key)
    resp["Body"].read()
    return resp.get("TagCount")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """Removing the tag keys just added restores the tag set an object was uploaded with, as
    GetObjectTagging and GetObject's tag count both read it, and never rewrites the object.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-otag-")
    params: dict = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _empty_then_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "ledger/entry-0001.csv"
    body = b"id,amount\n1,42\n"
    s3.put_object(Bucket=bucket, Key=key, Body=body, Tagging="team=ledger&tier=cold")
    etag = s3.head_object(Bucket=bucket, Key=key)["ETag"]

    before = _tag_map(s3, bucket, key)
    assert before == {"team": "ledger", "tier": "cold"}, f"upload tags read back as {before!r}"
    assert _tag_count(s3, bucket, key) == 2, "GetObject should count the two upload tags"

    added = {"review": "pending", "owner": "ops"}
    widened = [{"Key": k, "Value": v} for k, v in {**before, **added}.items()]
    s3.put_object_tagging(Bucket=bucket, Key=key, Tagging={"TagSet": widened})
    assert _tag_map(s3, bucket, key) == {**before, **added}, "the widened tag set did not read back"
    assert _tag_count(s3, bucket, key) == 4, "GetObject should count four tags after widening"

    current = s3.get_object_tagging(Bucket=bucket, Key=key)["TagSet"]
    narrowed = [t for t in current if t["Key"] not in added]
    s3.put_object_tagging(Bucket=bucket, Key=key, Tagging={"TagSet": narrowed})

    restored = _tag_map(s3, bucket, key)
    assert restored == before, f"removing {sorted(added)!r} should restore {before!r}, got {restored!r}"
    assert _tag_count(s3, bucket, key) == 2, "GetObject should count the two restored tags"
    head = s3.head_object(Bucket=bucket, Key=key)
    assert head["ETag"] == etag, f"retagging changed the object's ETag from {etag!r} to {head['ETag']!r}"
    data = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert data == body, f"retagging changed the object's bytes: {data!r}"

    # An object uploaded with no tags returns to an empty tag set after DeleteObjectTagging.
    bare = "ledger/entry-0002.csv"
    s3.put_object(Bucket=bucket, Key=bare, Body=body)
    assert _tag_map(s3, bucket, bare) == {}, "an object uploaded without tags reads back tagged"
    s3.put_object_tagging(Bucket=bucket, Key=bare, Tagging={"TagSet": [{"Key": "review", "Value": "pending"}]})
    assert _tag_count(s3, bucket, bare) == 1, "GetObject should count the one added tag"
    s3.delete_object_tagging(Bucket=bucket, Key=bare)
    assert _tag_map(s3, bucket, bare) == {}, "DeleteObjectTagging should return the tag set to empty"
    assert _tag_count(s3, bucket, bare) is None, "GetObject still reports a tag count with no tags left"
    assert _tag_map(s3, bucket, key) == before, "untagging one object changed another object's tags"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
