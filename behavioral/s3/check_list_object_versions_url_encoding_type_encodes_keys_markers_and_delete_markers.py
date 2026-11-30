"""list-object-versions-url-encoding-type-encodes-keys-markers-and-delete-markers."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-object-versions-url-encoding-type-encodes-keys-markers-and-delete-markers"
GROUP = "subdirectory-listing"
SERVICES = ["s3"]

_KEYS = ("my docs/a b.txt", "plain/x.txt", "trash can/old.txt")
_GONE = "trash can/old.txt"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ListObjectVersions with EncodingType=url form-encodes version keys, delete-marker keys, Prefix,
    KeyMarker and NextKeyMarker, so a version walk resuming from a marker must decode it first.
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjectVersions.html
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-subdir-")
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    for key in _KEYS:
        s3.put_object(Bucket=bucket, Key=key, Body=b"x")
    s3.delete_object(Bucket=bucket, Key=_GONE)

    # Control: without an explicit EncodingType the SDK requests url encoding and decodes it itself.
    decoded = s3.list_object_versions(Bucket=bucket)
    got = (_version_keys(decoded), _marker_keys(decoded))
    assert got == (list(_KEYS), [_GONE]), (
        f"the SDK-decoded version listing should hold {list(_KEYS)!r} and one delete marker on "
        f"{_GONE!r}; got {got!r}"
    )

    raw = s3.list_object_versions(Bucket=bucket, EncodingType="url")
    assert raw.get("EncodingType") == "url", (
        f"the response must echo EncodingType='url', got {raw.get('EncodingType')!r}"
    )
    want = ["my+docs/a+b.txt", "plain/x.txt", "trash+can/old.txt"]
    assert _version_keys(raw) == want, (
        f"with EncodingType=url every version Key is form-encoded; expected {want!r}, got "
        f"{_version_keys(raw)!r}"
    )
    assert _marker_keys(raw) == ["trash+can/old.txt"], (
        f"the delete marker's Key is encoded like a version's; expected ['trash+can/old.txt'], got "
        f"{_marker_keys(raw)!r}"
    )

    scoped = s3.list_object_versions(Bucket=bucket, EncodingType="url", Prefix="trash can/")
    got = (scoped.get("Prefix"), _version_keys(scoped), _marker_keys(scoped))
    assert got == ("trash+can/", ["trash+can/old.txt"], ["trash+can/old.txt"]), (
        f"the echoed Prefix and the keys under it must be encoded; got {got!r}"
    )

    first = s3.list_object_versions(Bucket=bucket, EncodingType="url", MaxKeys=1)
    got = (first["IsTruncated"], first.get("NextKeyMarker"), _version_keys(first))
    assert got == (True, "my+docs/a+b.txt", ["my+docs/a+b.txt"]), (
        f"a one-entry page must be truncated with an encoded NextKeyMarker; got {got!r}"
    )
    # The request marker is the raw key; only the response is encoded.
    second = s3.list_object_versions(
        Bucket=bucket, EncodingType="url", MaxKeys=1, KeyMarker=_KEYS[0],
        VersionIdMarker=first["NextVersionIdMarker"])
    got = (second.get("KeyMarker"), _version_keys(second))
    assert got == ("my+docs/a+b.txt", ["plain/x.txt"]), (
        f"resuming from the decoded marker must echo it encoded and continue at the next key; "
        f"got {got!r}"
    )


def _version_keys(resp: dict) -> list[str]:
    """The Key of every version on one page, in the order the service returned them."""
    return [v["Key"] for v in resp.get("Versions") or []]


def _marker_keys(resp: dict) -> list[str]:
    """The Key of every delete marker on one page, in the order the service returned them."""
    return [m["Key"] for m in resp.get("DeleteMarkers") or []]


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
