"""metadata-annotation-table-update-unknown-state-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'metadata-annotation-table-update-unknown-state-rejected'
GROUP = 'metadata-configuration'
SERVICES = ['s3']

_BAD_STATE = ("InvalidRequest", "Request invalid")
_NO_CONFIG = ("MetadataConfigurationNotFound", "The metadata configuration was not found")


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; a success fails the check."""
    try:
        out = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _drop_bucket(s3, bucket: str) -> None:
    """Remove every object version and delete marker, then the bucket itself."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                      for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An annotation-table ConfigurationState other than ENABLED or DISABLED is refused as an
    invalid request before S3 looks for a metadata configuration, which the legal value then lacks.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-annot-")

    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    bad = _refusal(lambda: s3.update_bucket_metadata_annotation_table_configuration(
        Bucket=bucket, AnnotationTableConfiguration={"ConfigurationState": "PAUSED"}))
    assert bad == _BAD_STATE, f"ConfigurationState PAUSED gave {bad!r}, expected {_BAD_STATE!r}"

    legal = _refusal(lambda: s3.update_bucket_metadata_annotation_table_configuration(
        Bucket=bucket, AnnotationTableConfiguration={"ConfigurationState": "DISABLED"}))
    assert legal == _NO_CONFIG, (
        f"ConfigurationState DISABLED on a bucket with no metadata configuration gave {legal!r}, "
        f"expected {_NO_CONFIG!r}"
    )

    read = _refusal(lambda: s3.get_bucket_metadata_configuration(Bucket=bucket))
    assert read == _NO_CONFIG, f"GetBucketMetadataConfiguration gave {read!r}, expected {_NO_CONFIG!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
