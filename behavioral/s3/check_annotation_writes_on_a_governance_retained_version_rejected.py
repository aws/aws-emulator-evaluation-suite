"""annotation-writes-on-a-governance-retained-version-rejected."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotation-writes-on-a-governance-retained-version-rejected"
GROUP = "object_annotations"
SERVICES = ["s3"]

_KEY = "records/claim-2291.txt"
_LOCKED_MESSAGE = "Access Denied because object protected by object lock retention."


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _empty_and_delete(s3, bucket: str) -> None:
    """Delete every version past its governance retention, then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(
                    Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"],
                    BypassGovernanceRetention=True,
                )
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _annotation_names(s3, bucket: str, version: str) -> list[str]:
    listing = s3.list_object_annotations(Bucket=bucket, Key=_KEY, VersionId=version)
    return sorted(a["AnnotationName"] for a in listing.get("Annotations", []))


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """While a version is under GOVERNANCE retention, adding or deleting an annotation is refused
    with AccessDenied and leaves its annotations readable and unchanged; once the retention is
    lifted the same writes succeed.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-annlock-")
    create = {"Bucket": bucket, "ObjectLockEnabledForBucket": True}
    # us-east-1 is the one Region that rejects a LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _empty_and_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    version = s3.put_object(
        Bucket=bucket, Key=_KEY, Body=b"claim body", ChecksumAlgorithm="SHA256"
    )["VersionId"]
    assert isinstance(version, str) and version and version != "null", (
        f"PutObject on an Object Lock bucket returned VersionId {version!r}, expected a "
        "non-empty id other than 'null'"
    )
    s3.put_object_annotation(
        Bucket=bucket, Key=_KEY, VersionId=version, AnnotationName="classification",
        AnnotationPayload=b"confidential",
    )

    until = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(days=1)
    s3.put_object_retention(
        Bucket=bucket, Key=_KEY, VersionId=version,
        Retention={"Mode": "GOVERNANCE", "RetainUntilDate": until},
    )
    mode = s3.get_object_retention(Bucket=bucket, Key=_KEY, VersionId=version)["Retention"]["Mode"]
    assert mode == "GOVERNANCE", f"the version's retention mode reads {mode!r}, set GOVERNANCE"

    def add_reviewer():
        return s3.put_object_annotation(
            Bucket=bucket, Key=_KEY, VersionId=version, AnnotationName="reviewer",
            AnnotationPayload=b"auditor-7",
        )

    def drop_classification():
        return s3.delete_object_annotation(
            Bucket=bucket, Key=_KEY, VersionId=version, AnnotationName="classification"
        )

    put_refusal = _refusal(add_reviewer)
    assert put_refusal == ("AccessDenied", _LOCKED_MESSAGE), (
        f"PutObjectAnnotation on a retained version answered {put_refusal!r}"
    )
    delete_refusal = _refusal(drop_classification)
    assert delete_refusal == ("AccessDenied", _LOCKED_MESSAGE), (
        f"DeleteObjectAnnotation on a retained version answered {delete_refusal!r}"
    )

    names = _annotation_names(s3, bucket, version)
    assert names == ["classification"], f"annotations on the retained version are {names!r}"
    kept = s3.get_object_annotation(
        Bucket=bucket, Key=_KEY, VersionId=version, AnnotationName="classification"
    )["AnnotationPayload"].read()
    assert kept == b"confidential", f"the annotation written before the lock reads {kept!r}"

    s3.put_object_retention(
        Bucket=bucket, Key=_KEY, VersionId=version, Retention={}, BypassGovernanceRetention=True
    )
    add_reviewer()
    drop_classification()
    names = _annotation_names(s3, bucket, version)
    assert names == ["reviewer"], f"after the retention was lifted the annotations are {names!r}"
    reviewer = s3.get_object_annotation(
        Bucket=bucket, Key=_KEY, VersionId=version, AnnotationName="reviewer"
    )["AnnotationPayload"].read()
    assert reviewer == b"auditor-7", f"the annotation added after the lift reads {reviewer!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
