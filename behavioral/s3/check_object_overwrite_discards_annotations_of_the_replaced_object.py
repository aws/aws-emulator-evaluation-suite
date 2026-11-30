"""object-overwrite-discards-annotations-of-the-replaced-object."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "object-overwrite-discards-annotations-of-the-replaced-object"
GROUP = "object_annotations"
SERVICES = ["s3"]

_MISSING_NOTE = ("NoSuchAnnotation", "The specified annotation does not exist.")


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        body = exc.response.get("Error", {})
        return body.get("Code"), body.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_bucket(s3, bucket: str) -> None:
    """Remove every object version and delete marker, then the bucket; raises on any other error."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _names(s3, bucket: str, key: str) -> list:
    listing = s3.list_object_annotations(Bucket=bucket, Key=key)
    return sorted(a["AnnotationName"] for a in listing["Annotations"])


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """In an unversioned bucket, PutObject over an annotated key replaces the object together with
    its annotations: the new object starts with none, while another key's annotations are untouched.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-annover-")
    s3.create_bucket(
        Bucket=bucket,
        CreateBucketConfiguration={
            "LocationConstraint": ctx.region,
            "Tags": [{"Key": "sim2real", "Value": CHECK}],
        },
    )
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))

    target, bystander = "reports/weekly.pdf", "reports/monthly.pdf"
    s3.put_object(Bucket=bucket, Key=target, Body=b"%PDF-week-1")
    s3.put_object(Bucket=bucket, Key=bystander, Body=b"%PDF-month-1")
    for key in (target, bystander):
        s3.put_object_annotation(Bucket=bucket, Key=key, AnnotationName="approved-by", AnnotationPayload=b"finance")
        s3.put_object_annotation(Bucket=bucket, Key=key, AnnotationName="retention", AnnotationPayload=b"7y")
    before = _names(s3, bucket, target)
    assert before == ["approved-by", "retention"], f"annotations before the overwrite were {before!r}"

    s3.put_object(Bucket=bucket, Key=target, Body=b"%PDF-week-2")
    body = s3.get_object(Bucket=bucket, Key=target)["Body"].read()
    assert body == b"%PDF-week-2", f"overwritten object reads back as {body!r}"

    after = _names(s3, bucket, target)
    assert after == [], f"the replacement object inherited annotations {after!r}; expected none"
    gone = _refusal(lambda: s3.get_object_annotation(Bucket=bucket, Key=target, AnnotationName="approved-by"))
    assert gone == _MISSING_NOTE, f"annotation of the replaced object: expected {_MISSING_NOTE!r}, got {gone!r}"

    kept = _names(s3, bucket, bystander)
    assert kept == ["approved-by", "retention"], f"the other key's annotations changed to {kept!r}"
    kept_payload = s3.get_object_annotation(
        Bucket=bucket, Key=bystander, AnnotationName="retention"
    )["AnnotationPayload"].read()
    assert kept_payload == b"7y", f"the other key's retention payload is now {kept_payload!r}"

    s3.put_object_annotation(Bucket=bucket, Key=target, AnnotationName="approved-by", AnnotationPayload=b"legal")
    fresh = s3.get_object_annotation(Bucket=bucket, Key=target, AnnotationName="approved-by")["AnnotationPayload"].read()
    assert fresh == b"legal", f"annotation on the replacement object reads back as {fresh!r}"
    assert _names(s3, bucket, target) == ["approved-by"], "the replacement object should hold exactly one annotation"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
