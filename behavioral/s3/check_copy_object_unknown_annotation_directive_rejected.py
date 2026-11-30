"""copy-object-unknown-annotation-directive-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-object-unknown-annotation-directive-rejected"
GROUP = "object-annotations"
SERVICES = ["s3"]

_NOTE = b'{"reviewer": "Jane Doe", "status": "approved"}'
_REFUSED_MESSAGE = "The annotation directive is not valid. Valid values are COPY and EXCLUDE."


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error fn() raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"S3 accepted a request it should refuse; it answered {result!r}")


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


def _keys(s3, bucket: str) -> list[str]:
    found = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        found.extend(o["Key"] for o in page.get("Contents", []))
    return sorted(found)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """CopyObject accepts only COPY or EXCLUDE as the annotation directive: COPY carries the
    annotation to the copy, a lowercase spelling is refused with InvalidArgument and writes no object.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-ann-dir-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    source = "drafts/report.txt"
    s3.put_object(Bucket=bucket, Key=source, Body=b"quarterly report draft")
    s3.put_object_annotation(Bucket=bucket, Key=source, AnnotationName="review", AnnotationPayload=_NOTE)

    copied = "final/report.txt"
    s3.copy_object(
        Bucket=bucket, Key=copied, CopySource={"Bucket": bucket, "Key": source}, AnnotationDirective="COPY"
    )
    carried = s3.get_object_annotation(Bucket=bucket, Key=copied, AnnotationName="review")
    carried_bytes = carried["AnnotationPayload"].read()
    assert carried_bytes == _NOTE, f"COPY gave the copy annotation payload {carried_bytes!r}, expected {_NOTE!r}"

    refused = "archive/report.txt"
    code, message = _refusal(
        lambda: s3.copy_object(
            Bucket=bucket, Key=refused, CopySource={"Bucket": bucket, "Key": source},
            AnnotationDirective="copy",
        )
    )
    assert code == "InvalidArgument", f"a lowercase annotation directive answered {code!r}: {message!r}"
    assert message == _REFUSED_MESSAGE, f"InvalidArgument carried message {message!r}"

    code, message = _refusal(lambda: s3.head_object(Bucket=bucket, Key=refused))
    assert code == "404", f"the refused copy's key answered HeadObject with {code!r}, expected 404"

    present = _keys(s3, bucket)
    assert present == [source, copied], f"after the refused copy the bucket holds {present!r}"

    names = sorted(
        a["AnnotationName"] for a in s3.list_object_annotations(Bucket=bucket, Key=source)["Annotations"]
    )
    assert names == ["review"], f"the source's annotations became {names!r} after the copies"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
