"""copy-object-copy-source-without-key-segment-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-object-copy-source-without-key-segment-rejected"
GROUP = "copy"
SERVICES = ["s3"]

_PAYLOAD = b"copy source payload: 0123456789abcdef\n"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _purge(s3, bucket: str) -> None:
    """Remove every object version and delete marker, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _keys(s3, bucket: str) -> list[str]:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
    return sorted(o["Key"] for page in pages for o in page.get("Contents", []))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A copy source naming only a bucket, with or without a trailing slash, is refused and
    writes no destination object, while bucket/key copies the exact source bytes.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-s3-cpsrc-")

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _purge(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    s3.put_object(Bucket=bucket, Key="origin/data.bin", Body=_PAYLOAD)

    bare = _refusal(
        lambda: s3.copy_object(Bucket=bucket, Key="dest/bare.bin", CopySource=bucket)
    )
    assert bare == ("InvalidArgument", "Invalid copy source object key"), (
        f"a copy source with no slash answered {bare!r}"
    )

    trailing = _refusal(
        lambda: s3.copy_object(Bucket=bucket, Key="dest/trailing.bin", CopySource=f"{bucket}/")
    )
    assert trailing == ("InvalidArgument", "Invalid copy source object key"), (
        f"a copy source ending in a slash with no key answered {trailing!r}"
    )

    listed = _keys(s3, bucket)
    assert listed == ["origin/data.bin"], (
        f"after two refused copies the bucket lists {listed!r}, expected only the source"
    )
    missing = _refusal(lambda: s3.get_object(Bucket=bucket, Key="dest/bare.bin"))
    assert missing == ("NoSuchKey", "The specified key does not exist."), (
        f"reading the refused destination answered {missing!r}"
    )

    # Legal neighbour: bucket/key matches the pattern and copies the bytes.
    s3.copy_object(Bucket=bucket, Key="dest/ok.bin", CopySource=f"{bucket}/origin/data.bin")
    body = s3.get_object(Bucket=bucket, Key="dest/ok.bin")["Body"].read()
    assert body == _PAYLOAD, f"the copied object holds {body!r}, expected {_PAYLOAD!r}"
    assert _keys(s3, bucket) == ["dest/ok.bin", "origin/data.bin"], (
        f"after the accepted copy the bucket lists {_keys(s3, bucket)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
