"""listing-a-deleted-bucket-rejected-nosuchbucket."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "listing-a-deleted-bucket-rejected-nosuchbucket"
GROUP = "subdirectory-listing"
SERVICES = ["s3"]

_MISSING = "The specified bucket does not exist"


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Once a bucket that listed a subdirectory is deleted, ListObjectsV2 and ListObjects on it are
    NoSuchBucket naming that bucket, never a stale or empty listing of its old contents.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-subdir-")
    s3.put_object(Bucket=bucket, Key="documents/sample.txt", Body=b"Hello world!!.")
    control = _prefixes(s3.list_objects_v2(Bucket=bucket, Delimiter="/"))
    assert control == ["documents/"], (
        f"positive control: the live bucket must list ['documents/'], got {control!r}"
    )

    s3.delete_object(Bucket=bucket, Key="documents/sample.txt")
    s3.delete_bucket(Bucket=bucket)

    err = _refused_eventually(lambda: s3.list_objects_v2(Bucket=bucket, Delimiter="/"),
                              "ListObjectsV2 on the deleted bucket")
    assert err == ("NoSuchBucket", _MISSING, bucket), (
        f"ListObjectsV2 on the deleted bucket must be NoSuchBucket with {_MISSING!r} naming the "
        f"bucket; got {err!r}"
    )
    err_v1 = _refused_eventually(lambda: s3.list_objects(Bucket=bucket, Delimiter="/"),
                                 "ListObjects on the deleted bucket")
    assert err_v1 == ("NoSuchBucket", _MISSING, bucket), (
        f"ListObjects on the deleted bucket must be NoSuchBucket with {_MISSING!r} naming the "
        f"bucket; got {err_v1!r}"
    )


def _prefixes(resp: dict) -> list[str]:
    """The CommonPrefixes of one listing page, in the order the service returned them."""
    return [p["Prefix"] for p in resp.get("CommonPrefixes") or []]


def _refused_eventually(fn, what: str, *, budget_s: float = 60.0) -> tuple:
    """(Code, Message, BucketName) once fn() is refused; a bucket delete may reach a list late."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            result = fn()
        except ClientError as exc:
            err = exc.response["Error"]
            return err["Code"], err.get("Message"), err.get("BucketName")
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} still answered {budget_s}s after the delete: {result!r}")
        time.sleep(2)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _new_bucket(ctx, s3, prefix: str, **extra) -> str:
    """A fresh bucket under ctx.unique_name whose teardown is registered right after the create."""
    name = ctx.unique_name(prefix)
    kwargs = {"Bucket": name, **extra}
    # us-east-1 is S3's region-pinned default: CreateBucket rejects an explicit LocationConstraint there.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, name), "NoSuchBucket"))
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Abort open uploads, delete every version and delete marker, then the bucket; a failure raises."""
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads") or []:
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            resp = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
            if resp.get("Errors"):
                raise AssertionError(
                    f"could not delete {len(resp['Errors'])} version(s) in {bucket}: "
                    f"{resp['Errors'][:3]!r}"
                )
    s3.delete_bucket(Bucket=bucket)


def _error(fn) -> tuple:
    """(Code, HTTP status, Message) of the ClientError fn() raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Message")
    raise AssertionError(f"the call succeeded where AWS refuses it: {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
