"""put-object-annotation-empty-name-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'put-object-annotation-empty-name-rejected'
GROUP = 'object-annotations'
SERVICES = ['s3']

_NAME_REQUIRED = ("UserAnnotationNameMustBeSpecified", "You must specify a user annotation name.")


def _refusal(fn):
    """(code, message, HTTP status) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return err["Code"], err["Message"], status
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _empty_and_drop(s3, bucket: str) -> None:
    """Delete every object version and marker, then the bucket; only NoSuchBucket means gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """PutObjectAnnotation with an empty annotation name is refused with 400
    UserAnnotationNameMustBeSpecified and stores nothing, while a one-character name is accepted.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-annot-empty-")
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _empty_and_drop(s3, bucket))

    key = "reports/quarterly.csv"
    body = b"region,total\nwest,42\n"
    s3.put_object(Bucket=bucket, Key=key, Body=body)

    # The shortest legal name is the neighbour of the empty one.
    kept = s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="q", AnnotationPayload=b"reviewed")
    assert kept["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"a one-character annotation name was not accepted: {kept['ResponseMetadata']!r}")

    got = _refusal(lambda: s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="", AnnotationPayload=b"orphan"))
    assert got == (*_NAME_REQUIRED, 400), (
        f"an empty annotation name gave {got!r}, expected {(*_NAME_REQUIRED, 400)!r}")

    listed = s3.list_object_annotations(Bucket=bucket, Key=key)
    names = [a["AnnotationName"] for a in listed["Annotations"]]
    assert names == ["q"], f"the object's annotations are {names!r}, expected only 'q'"
    assert listed["AnnotationCount"] == 1, (
        f"AnnotationCount is {listed['AnnotationCount']!r} after one accepted and one refused put")

    payload = s3.get_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="q")["AnnotationPayload"].read()
    assert payload == b"reviewed", f"the kept annotation's payload is {payload!r}"

    content = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert content == body, f"the annotated object's bytes changed to {content!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
