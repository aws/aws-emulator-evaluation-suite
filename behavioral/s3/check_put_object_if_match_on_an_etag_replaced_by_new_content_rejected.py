"""put-object-if-match-on-an-etag-replaced-by-new-content-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-if-match-on-an-etag-replaced-by-new-content-rejected"
GROUP = "conditional-writes"
SERVICES = ["s3"]

_ORIGINAL = b"inventory snapshot: 12 crates\n"
_CHANGED = b"inventory snapshot: 15 crates\n"
_LATE = b"inventory snapshot: written by a stale reader\n"
_FRESH = b"inventory snapshot: written by a current reader\n"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(Error.Code, Error.Message) of the refusal ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the write to be refused, but it succeeded: {result!r}")


def _make_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-behav-ifmatch-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda b=bucket: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """If-Match on PutObject compares content ETags: a metadata-only rewrite keeps a reader's ETag
    valid, but once the bytes change that ETag is refused with PreconditionFailed (412).

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)
    key = "stock/snapshot.txt"

    seen = s3.put_object(Bucket=bucket, Key=key, Body=_ORIGINAL, Metadata={"source": "scanner"})
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey"))
    etag = seen["ETag"]
    assert len(etag) == 34 and etag.startswith('"') and etag.endswith('"'), (
        f"PutObject returned an ETag of unexpected shape {etag!r}"
    )

    # Same bytes, new metadata, conditioned on the ETag the reader holds: accepted.
    relabel = s3.put_object(Bucket=bucket, Key=key, Body=_ORIGINAL, IfMatch=etag,
                            Metadata={"source": "audit"})
    assert relabel["ETag"] == etag, (
        f"a metadata-only conditional rewrite returned ETag {relabel['ETag']!r}, not {etag!r}"
    )

    changed = s3.put_object(Bucket=bucket, Key=key, Body=_CHANGED, IfMatch=etag,
                            Metadata={"source": "audit"})["ETag"]
    assert changed != etag, f"new bytes kept the ETag {etag!r}"

    got = _refusal(lambda: s3.put_object(Bucket=bucket, Key=key, Body=_LATE, IfMatch=etag))
    want = ("PreconditionFailed", "At least one of the pre-conditions you specified did not hold")
    assert got == want, f"PutObject If-Match on a replaced ETag answered {got!r}, expected {want!r}"

    current = s3.get_object(Bucket=bucket, Key=key)
    state = (current["Body"].read(), current["ETag"], current["Metadata"])
    assert state == (_CHANGED, changed, {"source": "audit"}), (
        f"after the refused write the object is {state!r}"
    )

    fresh = s3.put_object(Bucket=bucket, Key=key, Body=_FRESH, IfMatch=changed)["ETag"]
    final = s3.get_object(Bucket=bucket, Key=key)
    served = (final["Body"].read(), final["ETag"])
    assert served == (_FRESH, fresh), (
        f"after the write conditioned on the current ETag GetObject served {served!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
