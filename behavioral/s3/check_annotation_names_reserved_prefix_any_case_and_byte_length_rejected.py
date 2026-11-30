"""annotation-names-reserved-prefix-any-case-and-byte-length-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotation-names-reserved-prefix-any-case-and-byte-length-rejected"
GROUP = "validation"
SERVICES = ["s3"]

_KEY = "names/subject.txt"
_RESERVED = "Your annotation name cannot start with 'aws' or 's3'."
_BAD_CHARS = "Your annotation name contains invalid characters."
_TOO_LONG = "Your annotation name is too long."
_TWO_BYTE = "é"  # one character, two UTF-8 bytes


def _drop_bucket(s3, bucket: str) -> None:
    """Empty and delete ``bucket``; only NoSuchBucket counts as already gone."""
    try:
        listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
        if listed:
            gone = s3.delete_objects(
                Bucket=bucket, Delete={"Objects": [{"Key": o["Key"]} for o in listed]}
            )
            if gone.get("Errors"):
                raise RuntimeError(f"objects left behind in the bucket: {gone['Errors'][:3]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _refused(fn) -> dict:
    """The Error dict of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response.get("Error", {})
    raise AssertionError(f"expected the annotation name to be refused, but it was stored: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The aws/s3 name prefixes are reserved in any letter case and a whitespace-only name is
    refused, while the length limit counts UTF-8 bytes: 256 two-byte letters fit, 257 do not.
    Only the accepted names are stored and listed.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/annotations-overview.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-annname-").lower()[:63]
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_object(Bucket=bucket, Key=_KEY, Body=b"parent object for annotation names")

    def put(name: str, payload: str):
        return s3.put_object_annotation(
            Bucket=bucket, Key=_KEY, AnnotationName=name, AnnotationPayload=payload.encode()
        )

    # Accepted neighbours: the reserved word away from the start, letters of other scripts,
    # and a name of exactly 512 bytes made of 256 characters.
    trailing = "label.s3"
    letters = "étiquette-文書"
    fits = _TWO_BYTE * 256
    accepted = {trailing: "reserved word at the end", letters: "letters of any script", fits: "512 bytes"}
    for name, payload in accepted.items():
        out = put(name, payload)
        assert out["AnnotationName"] == name, f"PutObjectAnnotation echoed {out.get('AnnotationName')!r}"

    for name in ("S3Label", "Aws-owner"):
        err = _refused(lambda n=name: put(n, "reserved prefix"))
        got = (err.get("Code"), err.get("Message"))
        assert got == ("InvalidAnnotation", _RESERVED), f"name {name!r} was refused with {got!r}"

    blank = _refused(lambda: put("   ", "whitespace only"))
    got = (blank.get("Code"), blank.get("Message"))
    assert got == ("InvalidAnnotation", _BAD_CHARS), f"a whitespace-only name was refused with {got!r}"

    over = _TWO_BYTE * 257
    long_err = _refused(lambda: put(over, "514 bytes"))
    got = (long_err.get("Code"), long_err.get("Message"))
    assert got == ("AnnotationNameTooLong", _TOO_LONG), f"a 514-byte name was refused with {got!r}"
    sizes = (long_err.get("Size"), long_err.get("MaxSizeAllowed"))
    assert sizes == ("514", "512"), f"the refusal reported Size/MaxSizeAllowed {sizes!r}, not bytes"

    # A reserved name is refused on read as well, before any lookup.
    read_err = _refused(
        lambda: s3.get_object_annotation(Bucket=bucket, Key=_KEY, AnnotationName="S3Label")
    )
    got = (read_err.get("Code"), read_err.get("Message"))
    assert got == ("InvalidAnnotation", _RESERVED), f"reading a reserved name gave {got!r}"

    for name, payload in accepted.items():
        body = s3.get_object_annotation(Bucket=bucket, Key=_KEY, AnnotationName=name)
        data = body["AnnotationPayload"].read().decode()
        assert data == payload, f"annotation {name[:20]!r} read back {data!r}, expected {payload!r}"

    listed = s3.list_object_annotations(Bucket=bucket, Key=_KEY)
    names = sorted(a["AnnotationName"] for a in listed["Annotations"])
    assert names == sorted(accepted), f"listed annotation names {names!r}, expected only the accepted three"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
