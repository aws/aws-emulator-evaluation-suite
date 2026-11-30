"""annotation-get-and-delete-with-empty-name-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotation-get-and-delete-with-empty-name-rejected"
GROUP = "annotations"
SERVICES = ["s3"]

_KEY = "media/clip-0001.json"
_NAME_REQUIRED = ("UserAnnotationNameMustBeSpecified", "You must specify a user annotation name.", 400)


def _refusal(fn):
    """(code, message, HTTP status) of the ClientError fn() raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    """Delete every object version and then the bucket; a missing bucket counts as gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetObjectAnnotation and DeleteObjectAnnotation with an empty name are refused as a missing
    name and leave both annotations in place; a one-character name reads and deletes normally.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-ann-noname-").lower()[:63]
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(lambda: _empty_bucket_then_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_object(Bucket=bucket, Key=_KEY, Body=b'{"frames":240}')
    stored = {"z": b"shortest", "caption": b"a harbour at dusk"}
    for name, payload in stored.items():
        s3.put_object_annotation(Bucket=bucket, Key=_KEY, AnnotationName=name, AnnotationPayload=payload)

    got = _refusal(lambda: s3.get_object_annotation(Bucket=bucket, Key=_KEY, AnnotationName=""))
    assert got == _NAME_REQUIRED, f"GetObjectAnnotation with an empty name answered {got!r}"
    got = _refusal(lambda: s3.delete_object_annotation(Bucket=bucket, Key=_KEY, AnnotationName=""))
    assert got == _NAME_REQUIRED, f"DeleteObjectAnnotation with an empty name answered {got!r}"

    listed = s3.list_object_annotations(Bucket=bucket, Key=_KEY)
    names = sorted(a["AnnotationName"] for a in listed["Annotations"])
    assert names == sorted(stored), f"after the refused delete the object lists {names!r}"
    assert listed["AnnotationCount"] == 2, f"AnnotationCount is {listed['AnnotationCount']!r}, expected 2"
    for name, payload in stored.items():
        read = s3.get_object_annotation(Bucket=bucket, Key=_KEY, AnnotationName=name)["AnnotationPayload"].read()
        assert read == payload, f"annotation {name!r} reads {read!r}, expected {payload!r}"

    # The shortest legal name is the empty name's neighbour on the delete surface.
    s3.delete_object_annotation(Bucket=bucket, Key=_KEY, AnnotationName="z")
    listed = s3.list_object_annotations(Bucket=bucket, Key=_KEY)
    names = [a["AnnotationName"] for a in listed["Annotations"]]
    assert names == ["caption"], f"deleting 'z' left the object listing {names!r}, expected ['caption']"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
