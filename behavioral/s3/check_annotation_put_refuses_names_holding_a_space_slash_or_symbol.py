"""annotation-put-refuses-names-holding-a-space-slash-or-symbol."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotation-put-refuses-names-holding-a-space-slash-or-symbol"
GROUP = "validation"
SERVICES = ["s3"]

_KEY = "docs/contract.txt"
_ACCEPTED = {"2nd.legal-review": "cleared by counsel", "ελεγχος_01": "checked twice"}
_REFUSED_NAMES = ("legal review", "legal/review", "legal-review✓")
_BAD_CHARACTERS = ("InvalidAnnotation", "Your annotation name contains invalid characters.", 400)


def _refusal(fn):
    """(code, message, HTTP status) of the error ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"S3 stored an annotation it should refuse: {answer!r}")


def _remove_bucket(s3, bucket: str) -> None:
    """Delete the objects and then the bucket; only NoSuchBucket means it is already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _names(s3, bucket: str) -> list:
    """Every annotation name the object lists, across pages."""
    names, token = [], None
    while True:
        extra = {"ContinuationToken": token} if token else {}
        page = s3.list_object_annotations(Bucket=bucket, Key=_KEY, **extra)
        names.extend(a["AnnotationName"] for a in page.get("Annotations", []))
        token = page.get("NextContinuationToken")
        if not token:
            return sorted(names)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Annotation names take letters of any script, digits, underscore, period and hyphen, even as the
    first character; a space, a slash or a non-letter symbol is refused and nothing is stored for it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/annotations-overview.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-annchar-").lower()[:63]
    create = {"Bucket": bucket}
    # CreateBucket takes no LocationConstraint in us-east-1 only.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _remove_bucket(s3, b))
    s3.put_object(Bucket=bucket, Key=_KEY, Body=b"terms of the signed agreement")

    for name, payload in _ACCEPTED.items():
        echoed = s3.put_object_annotation(
            Bucket=bucket, Key=_KEY, AnnotationName=name, AnnotationPayload=payload.encode()
        )["AnnotationName"]
        assert echoed == name, f"writing {name!r} echoed the name {echoed!r}"

    for name in _REFUSED_NAMES:
        got = _refusal(
            lambda n=name: s3.put_object_annotation(
                Bucket=bucket, Key=_KEY, AnnotationName=n, AnnotationPayload=b"cleared by counsel"
            )
        )
        assert got == _BAD_CHARACTERS, f"the name {name!r} was answered with {got!r}"

    listed = _names(s3, bucket)
    assert listed == sorted(_ACCEPTED), f"the object lists annotations {listed!r}, expected {sorted(_ACCEPTED)!r}"
    for name, payload in _ACCEPTED.items():
        stored = s3.get_object_annotation(Bucket=bucket, Key=_KEY, AnnotationName=name)
        text = stored["AnnotationPayload"].read().decode()
        assert text == payload, f"annotation {name!r} read back {text!r}, expected {payload!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
