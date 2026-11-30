"""copy-object-unknown-tagging-directive-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-object-unknown-tagging-directive-rejected"
GROUP = "copy"
SERVICES = ["s3"]


def _drop_bucket(s3, bucket: str) -> None:
    """Empty every version out of ``bucket`` and delete it; NoSuchBucket means it is already gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _copy_refusal(fn):
    """(code, message) the copy is refused with; a copy that goes through fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"CopyObject with TaggingDirective 'MERGE' succeeded: {result!r}")


def _tag_set(s3, bucket: str, key: str) -> dict:
    return {t["Key"]: t["Value"] for t in s3.get_object_tagging(Bucket=bucket, Key=key)["TagSet"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """CopyObject refuses a TaggingDirective other than COPY or REPLACE and writes no destination;
    COPY carries the source tag set over and REPLACE swaps in the request's tags."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cptag-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))

    payload = b"tagged source payload"
    s3.put_object(Bucket=bucket, Key="origin.bin", Body=payload, Tagging="stage=raw&owner=ingest")
    source = {"Bucket": bucket, "Key": "origin.bin"}

    got = _copy_refusal(
        lambda: s3.copy_object(
            Bucket=bucket, Key="merged.bin", CopySource=source,
            TaggingDirective="MERGE", Tagging="stage=clean",
        )
    )
    assert got == ("InvalidArgument", "Unknown tagging directive."), (
        f"expected InvalidArgument 'Unknown tagging directive.', got {got!r}"
    )
    try:
        s3.head_object(Bucket=bucket, Key="merged.bin")
        leftover = None
    except ClientError as exc:
        leftover = exc.response["Error"]["Code"]
    assert leftover == "404", f"the refused copy left a destination object; HeadObject gave {leftover!r}"

    s3.copy_object(Bucket=bucket, Key="copied.bin", CopySource=source, TaggingDirective="COPY")
    copied = _tag_set(s3, bucket, "copied.bin")
    assert copied == {"stage": "raw", "owner": "ingest"}, f"COPY produced tags {copied!r}"

    s3.copy_object(
        Bucket=bucket, Key="replaced.bin", CopySource=source,
        TaggingDirective="REPLACE", Tagging="stage=clean",
    )
    replaced = _tag_set(s3, bucket, "replaced.bin")
    assert replaced == {"stage": "clean"}, f"REPLACE produced tags {replaced!r}"

    body = s3.get_object(Bucket=bucket, Key="replaced.bin")["Body"].read()
    assert body == payload, f"the copied bytes differ from the source: {body!r}"
    still = _tag_set(s3, bucket, "origin.bin")
    assert still == {"stage": "raw", "owner": "ingest"}, f"the source tags changed to {still!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
