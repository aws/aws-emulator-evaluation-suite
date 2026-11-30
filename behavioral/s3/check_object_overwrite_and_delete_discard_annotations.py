"""object-overwrite-and-delete-discard-annotations."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "object-overwrite-and-delete-discard-annotations"
GROUP = "object-annotations"
SERVICES = ["s3"]

_NO_KEY = ("NoSuchKey", "The specified key does not exist.")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error fn() raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"S3 answered a request it should refuse with {result!r}")


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; a leftover raises."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
            ]
            if doomed:
                answer = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
                if answer.get("Errors"):
                    raise RuntimeError(f"{len(answer['Errors'])} version(s) survived: {answer['Errors'][:3]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _annotation_names(s3, bucket: str, key: str) -> list[str]:
    names = []
    for page in s3.get_paginator("list_object_annotations").paginate(Bucket=bucket, Key=key):
        names.extend(a["AnnotationName"] for a in page.get("Annotations", []))
    return sorted(names)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Annotations belong to the object they were written on: in an unversioned bucket a new
    PutObject on the key starts with none, and once the key is deleted its annotations are gone too.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-ann-ovw-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "inbox/scan-0001.txt"
    first = s3.put_object(Bucket=bucket, Key=key, Body=b"first scan")
    for name, payload in (("ocr", b"first scan text"), ("pages", b"1")):
        s3.put_object_annotation(Bucket=bucket, Key=key, AnnotationName=name, AnnotationPayload=payload)
    before = _annotation_names(s3, bucket, key)
    assert before == ["ocr", "pages"], f"the first object lists annotations {before!r}"

    second = s3.put_object(Bucket=bucket, Key=key, Body=b"second scan, rescanned")
    assert second["ETag"] != first["ETag"], f"the overwrite kept ETag {first['ETag']!r}"
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert body == b"second scan, rescanned", f"the key serves {body!r} after the overwrite"

    after = _annotation_names(s3, bucket, key)
    assert after == [], f"the overwritten object still lists annotations {after!r}"
    code, message = _refusal(lambda: s3.get_object_annotation(Bucket=bucket, Key=key, AnnotationName="ocr"))
    assert (code, message) == ("NoSuchAnnotation", "The specified annotation does not exist."), (
        f"reading an annotation of the replaced object answered {code!r}: {message!r}"
    )

    # The new object takes annotations of its own.
    s3.put_object_annotation(Bucket=bucket, Key=key, AnnotationName="ocr", AnnotationPayload=b"second scan text")
    fresh = s3.get_object_annotation(Bucket=bucket, Key=key, AnnotationName="ocr")["AnnotationPayload"].read()
    assert fresh == b"second scan text", f"the new object's annotation reads {fresh!r}"

    s3.delete_object(Bucket=bucket, Key=key)
    code, message = _refusal(lambda: s3.list_object_annotations(Bucket=bucket, Key=key))
    assert (code, message) == _NO_KEY, f"listing annotations of the deleted key answered {code!r}: {message!r}"
    code, message = _refusal(
        lambda: s3.put_object_annotation(Bucket=bucket, Key=key, AnnotationName="ocr", AnnotationPayload=b"late")
    )
    assert (code, message) == _NO_KEY, f"annotating the deleted key answered {code!r}: {message!r}"

    # Re-creating the key yields an object with no annotations carried over.
    s3.put_object(Bucket=bucket, Key=key, Body=b"third scan")
    reborn = _annotation_names(s3, bucket, key)
    assert reborn == [], f"the re-created key lists annotations {reborn!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
