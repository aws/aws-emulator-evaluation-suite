"""copy-object-onto-itself-changing-only-the-annotation-directive-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-object-onto-itself-changing-only-the-annotation-directive-rejected"
GROUP = "annotations"
SERVICES = ["s3"]

_SELF_COPY = (
    "This copy request is illegal because it is trying to copy an object to itself without changing"
    " the object's metadata, storage class, website redirect location or encryption attributes."
)


def _refused(fn):
    """(http status, code, message) of the S3 error ``fn()`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return status, err.get("Code"), err.get("Message")
    raise AssertionError(f"S3 accepted a request it should refuse: {answer!r}")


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


def _names(s3, bucket: str, key: str) -> list:
    listed = s3.list_object_annotations(Bucket=bucket, Key=key)
    return sorted(a["AnnotationName"] for a in listed.get("Annotations", []))


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A copy of an object onto itself whose only change is AnnotationDirective EXCLUDE is refused
    and leaves the version and its annotation in place; replacing the metadata makes it legal.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CopyObject.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-selfcpy-")
    params = {"Bucket": bucket}
    # CreateBucket refuses a LocationConstraint naming its default Region, us-east-1.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _drop_versioned_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    key = "notes/memo.txt"
    first = s3.put_object(Bucket=bucket, Key=key, Body=b"memo body",
                          Metadata={"owner": "ops"})["VersionId"]
    s3.put_object_annotation(Bucket=bucket, Key=key, AnnotationName="review",
                             AnnotationPayload=b"approved")
    itself = {"Bucket": bucket, "Key": key}

    got = _refused(lambda: s3.copy_object(Bucket=bucket, Key=key, CopySource=itself,
                                          AnnotationDirective="EXCLUDE"))
    assert got == (400, "InvalidRequest", _SELF_COPY), (
        f"a self-copy changing only the annotation directive answered {got!r}")
    assert _versions(s3, bucket, key) == [first], (
        f"the refused self-copy left {len(_versions(s3, bucket, key))} versions, not 1")
    assert _names(s3, bucket, key) == ["review"], (
        f"after the refused self-copy the object lists annotations {_names(s3, bucket, key)!r}")

    # Legal neighbour: the same self-copy with replaced metadata writes a new version.
    made = s3.copy_object(Bucket=bucket, Key=key, CopySource=itself, AnnotationDirective="EXCLUDE",
                          MetadataDirective="REPLACE", Metadata={"owner": "finance"})
    second = made["VersionId"]
    assert second != first, "the legal self-copy did not mint a new version id"
    head = s3.head_object(Bucket=bucket, Key=key)
    assert head["Metadata"] == {"owner": "finance"}, f"the new version's metadata is {head['Metadata']!r}"
    assert _names(s3, bucket, key) == [], (
        f"the EXCLUDE self-copy carries annotations {_names(s3, bucket, key)!r}")
    old = s3.list_object_annotations(Bucket=bucket, Key=key, VersionId=first).get("Annotations", [])
    assert [a["AnnotationName"] for a in old] == ["review"], (
        f"the replaced version's annotations became {old!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
