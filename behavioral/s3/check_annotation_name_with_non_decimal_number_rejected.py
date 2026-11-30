"""annotation-name-with-non-decimal-number-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotation-name-with-non-decimal-number-rejected"
GROUP = "annotations"
SERVICES = ["s3"]

_KEY = "scans/page.tif"
_BAD_CHARS = ("InvalidAnnotation", "Your annotation name contains invalid characters.", 400)

# Decimal digits of other scripts: ARABIC-INDIC DIGIT THREE, BENGALI DIGIT SEVEN, FULLWIDTH DIGIT FIVE.
_DECIMAL = {"page٣": b"arabic-indic", "page৭": b"bengali", "page５": b"fullwidth"}
# Numbers that are not decimal digits: VULGAR FRACTION ONE HALF, SUPERSCRIPT TWO, ROMAN NUMERAL EIGHT.
_NON_DECIMAL = ("page½", "page²", "pageⅧ")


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """An annotation name may hold decimal digits of any script, but a fraction, superscript or
    Roman numeral is refused as an invalid character and nothing is stored under it."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-ann-digits-").lower()[:63]
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(lambda: _empty_bucket_then_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_KEY, Body=b"II*\x00scan")

    for name, payload in _DECIMAL.items():
        out = s3.put_object_annotation(Bucket=bucket, Key=_KEY, AnnotationName=name, AnnotationPayload=payload)
        assert out["AnnotationName"] == name, f"the put of {name!r} echoed {out.get('AnnotationName')!r}"

    for name in _NON_DECIMAL:
        got = _refusal(lambda n=name: s3.put_object_annotation(
            Bucket=bucket, Key=_KEY, AnnotationName=n, AnnotationPayload=b"refused"))
        assert got == _BAD_CHARS, f"a put named {name!r} answered {got!r}, expected {_BAD_CHARS!r}"

    listed = s3.list_object_annotations(Bucket=bucket, Key=_KEY)
    names = sorted(a["AnnotationName"] for a in listed["Annotations"])
    assert names == sorted(_DECIMAL), f"the object lists {names!r}, expected only {sorted(_DECIMAL)!r}"
    for name, payload in _DECIMAL.items():
        read = s3.get_object_annotation(Bucket=bucket, Key=_KEY, AnnotationName=name)["AnnotationPayload"].read()
        assert read == payload, f"annotation {name!r} reads {read!r}, expected {payload!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
