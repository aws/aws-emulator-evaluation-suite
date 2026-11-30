"""object-tag-set-changes-keep-annotations-on-the-same-version."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "object-tag-set-changes-keep-annotations-on-the-same-version"
GROUP = "annotations"
SERVICES = ["s3"]


def _drop_versioned_bucket(s3, bucket: str) -> None:
    """Delete every version and delete marker, then the bucket; only NoSuchBucket counts as gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _versions(s3, bucket: str, key: str) -> list:
    pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=key)
    return [v["VersionId"] for p in pages for v in p.get("Versions", []) if v["Key"] == key]


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Replacing and deleting an object's tag set mints no new version, keeps its ETag, and leaves the
    annotations on that version readable with their payloads.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-tagging.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-tagann-")
    params = {"Bucket": bucket}
    # CreateBucket refuses a LocationConstraint naming its default Region, us-east-1.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _drop_versioned_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    key = "invoices/2048.txt"
    written = s3.put_object(Bucket=bucket, Key=key, Body=b"invoice 2048: paid")
    version, etag = written["VersionId"], written["ETag"]
    s3.put_object_annotation(Bucket=bucket, Key=key, AnnotationName="ledger",
                             AnnotationPayload=b"posted to batch 7")

    tagged = s3.put_object_tagging(Bucket=bucket, Key=key, Tagging={"TagSet": [
        {"Key": "status", "Value": "settled"}, {"Key": "region", "Value": "west"}]})
    assert tagged.get("VersionId") == version, (
        "PutObjectTagging answered a different version than the one written")
    read = s3.get_object_tagging(Bucket=bucket, Key=key)
    got_tags = {t["Key"]: t["Value"] for t in read["TagSet"]}
    assert got_tags == {"status": "settled", "region": "west"}, f"the tag set read back {got_tags!r}"

    s3.put_object_tagging(Bucket=bucket, Key=key,
                          Tagging={"TagSet": [{"Key": "status", "Value": "archived"}]})
    s3.delete_object_tagging(Bucket=bucket, Key=key)
    cleared = s3.get_object_tagging(Bucket=bucket, Key=key)["TagSet"]
    assert cleared == [], f"after DeleteObjectTagging the tag set is {cleared!r}"

    head = s3.head_object(Bucket=bucket, Key=key)
    assert head["ETag"] == etag, "the tag set changes altered the object's ETag"
    assert head["VersionId"] == version, "the current version is no longer the one written"
    assert _versions(s3, bucket, key) == [version], (
        f"the key holds {len(_versions(s3, bucket, key))} versions after tag set changes, not 1")

    listed = s3.list_object_annotations(Bucket=bucket, Key=key).get("Annotations", [])
    assert [a["AnnotationName"] for a in listed] == ["ledger"], (
        f"after the tag set changes the object lists annotations {listed!r}")
    payload = s3.get_object_annotation(Bucket=bucket, Key=key, AnnotationName="ledger")
    assert payload["AnnotationPayload"].read() == b"posted to batch 7", (
        "the annotation payload changed across tag set changes")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
