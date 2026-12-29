"""delete-objects-without-any-integrity-header-rejected-and-keys-kept."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-objects-without-any-integrity-header-rejected-and-keys-kept"
GROUP = "request-checksums"
SERVICES = ["s3"]

_KEYS = ("batch/a.log", "batch/b.log", "batch/c.log")


def _strip_integrity_headers(request, **_):
    """Drop Content-MD5 and every x-amz-checksum / x-amz-sdk-checksum header before signing."""
    doomed = [h for h in request.headers.keys()
              if h.lower() == "content-md5" or h.lower().startswith(("x-amz-checksum-",
                                                                     "x-amz-sdk-checksum-"))]
    if not doomed:
        raise AssertionError("DeleteObjects went out with no integrity header to remove")
    for name in doomed:
        del request.headers[name]


def _refused_with(call) -> tuple:
    """``(code, message, status)`` the call is refused with; a success raises AssertionError."""
    try:
        out = call()
    except ClientError as exc:
        return (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"),
                exc.response["ResponseMetadata"]["HTTPStatusCode"])
    raise AssertionError(f"DeleteObjects was accepted, expected a refusal: {out!r}")


def _drop(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """DeleteObjects requires an integrity header: a request carrying neither Content-MD5 nor any
    x-amz-checksum header is refused and deletes nothing, while the same body with one deletes all.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObjects.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-dobnohdr-").lower()
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(lambda: _drop(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    for key in _KEYS:
        s3.put_object(Bucket=bucket, Key=key, Body=f"line for {key}\n".encode())
    batch = {"Objects": [{"Key": k} for k in _KEYS], "Quiet": False}

    hook = "before-sign.s3.DeleteObjects"
    s3.meta.events.register(hook, _strip_integrity_headers)
    try:
        got = _refused_with(lambda: s3.delete_objects(Bucket=bucket, Delete=batch))
    finally:
        s3.meta.events.unregister(hook, _strip_integrity_headers)
    want = ("InvalidRequest", "Missing required header for this request: Content-MD5 OR x-amz-checksum-*", 400)
    assert got == want, f"DeleteObjects with no integrity header answered {got!r}, want {want!r}"

    for key in _KEYS:
        kept = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        assert kept == f"line for {key}\n".encode(), (
            f"after the refused batch {key!r} reads {kept!r}; nothing may have been deleted"
        )

    done = s3.delete_objects(Bucket=bucket, Delete=batch)
    removed = sorted(d["Key"] for d in done.get("Deleted", []))
    assert removed == sorted(_KEYS), f"the same batch with its checksum deleted {removed!r}"
    assert not done.get("Errors"), f"the accepted batch reported errors {done.get('Errors')!r}"
    listed = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix="batch/") for o in page.get("Contents", [])]
    assert listed == [], f"the bucket still lists {listed!r} after the accepted batch"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
