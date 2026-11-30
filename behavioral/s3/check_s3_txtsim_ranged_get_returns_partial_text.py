"""s3-txtsim-ranged-get-returns-partial-text."""

from __future__ import annotations

import re
import time

from behavioral_harness import tags

CHECK = "s3-txtsim-ranged-get-returns-partial-text"
GROUP = "objects"
SERVICES = ["s3"]

BODY = b"sample text file uploaded to S3."


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A ranged GetObject on the seeded text still serves the partial bytes and Content-Range
    when IfMatch or IfNoneMatch is satisfied, and is rejected before the Range is ever applied
    -- with no Content-Range at all -- when the condition is not.
    """
    name = _make_bucket(ctx, ctx.unique_name("sim2real-txtsim-") + "-target")
    s3 = _s3(ctx)
    key = "dev_data.txt"
    etag = s3.put_object(Bucket=name, Key=key, Body=BODY)["ETag"]
    n = len(BODY)
    rng = "bytes=12-"
    want = (BODY[12:], f"bytes 12-{n - 1}/{n}", n - 12, 206)
    stale_etag = '"0123456789abcdef0123456789abcdef"'

    matched = _ranged_slice(s3.get_object(Bucket=name, Key=key, Range=rng, IfMatch=etag))
    assert matched == want, (
        f"a Range with a MATCHING IfMatch must still serve the partial bytes {want!r}; got "
        f"{matched!r}"
    )
    not_matched = _ranged_slice(s3.get_object(Bucket=name, Key=key, Range=rng, IfNoneMatch=stale_etag))
    assert not_matched == want, (
        f"a Range with a NON-matching IfNoneMatch must still serve the partial bytes {want!r}; got "
        f"{not_matched!r}"
    )

    stale_err = _error_response(lambda: s3.get_object(Bucket=name, Key=key, Range=rng, IfMatch=stale_etag))
    stale_outcome = (stale_err.get("Error", {}).get("Code"), stale_err.get("Error", {}).get("Message"),
                      stale_err["ResponseMetadata"]["HTTPStatusCode"], _has_content_range(stale_err))
    assert stale_outcome == ("PreconditionFailed", _PRECONDITION_MSG, 412, False), (
        f"a Range with a STALE IfMatch must be PreconditionFailed/412 with no Content-Range -- the "
        f"Range is never evaluated once the precondition fails; got {stale_outcome!r}"
    )

    current_err = _error_response(lambda: s3.get_object(Bucket=name, Key=key, Range=rng, IfNoneMatch=etag))
    current_outcome = (current_err.get("Error", {}).get("Code"),
                        current_err["ResponseMetadata"]["HTTPStatusCode"], _has_content_range(current_err))
    assert current_outcome == ("304", 304, False), (
        f"a Range with a MATCHING IfNoneMatch must be 304 with no Content-Range -- the Range is "
        f"never evaluated once the precondition fails; got {current_outcome!r}"
    )


_PRECONDITION_MSG = "At least one of the pre-conditions you specified did not hold"


def _ranged_slice(resp: dict) -> tuple:
    """(bytes, Content-Range, Content-Length, HTTP status) of a ranged GetObject response."""
    return (resp["Body"].read(), resp.get("ContentRange"), resp.get("ContentLength"),
            resp["ResponseMetadata"]["HTTPStatusCode"])


def _has_content_range(err: dict) -> bool:
    """Whether a Content-Range header leaked into a ClientError's response."""
    headers = {k.lower(): v for k, v in (err["ResponseMetadata"].get("HTTPHeaders") or {}).items()}
    return "content-range" in headers


class _UnexpectedSuccess(Exception):
    """The call under test did not raise. Never confusable with an error code."""


def _error_code(fn) -> str:
    """The ClientError code fn() raises. Raises if it unexpectedly SUCCEEDS."""
    return _error_response(fn).get("Error", {}).get("Code")


def _error_response(fn) -> dict:
    """The whole parsed error response fn() raises (headers included). Raises on success."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response
    raise _UnexpectedSuccess(
        "the call under test succeeded; real AWS rejects it, so accepting it is the finding"
    )


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=1.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _s3(ctx, region=None):
    return ctx.client("s3", region=region) if region else ctx.client("s3")


def _make_bucket(ctx, name: str, *, region=None, harden=True) -> str:
    """Create `name` in `region` (default: the check's region)
    — versioned, SSE-S3 by default, all public access blocked — and register its purge FIRST.

    us-east-1 is the one region whose CreateBucket takes NO LocationConstraint; every other region
    requires one naming itself.
    """
    region = region or ctx.region
    s3 = _s3(ctx, region)
    ctx.on_cleanup(lambda: _purge_bucket(s3, name))
    kwargs = {"Bucket": name}
    # region-pinned contract: us-east-1 is the one region whose CreateBucket omits the constraint.
    if region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": region}
    s3.create_bucket(**kwargs)
    _poll_until(lambda: _bucket_answers(s3, name), bool, timeout_s=60.0,
                description=f"bucket {name} answers HeadBucket")
    if harden:
        s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
        s3.put_bucket_encryption(Bucket=name, ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]})
        s3.put_public_access_block(Bucket=name, PublicAccessBlockConfiguration={
            "BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    return name


def _bucket_answers(s3, name: str) -> bool:
    from botocore.exceptions import ClientError

    try:
        s3.head_bucket(Bucket=name)
    except ClientError:
        return False
    return True


def _purge_bucket(s3, bucket: str) -> None:
    """Delete every version and delete marker, then the bucket; a failed delete raises."""
    from botocore.exceptions import ClientError

    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "NoSuchBucket":
            return
        raise


def _keys(s3, bucket: str, prefix: str = "") -> list[str]:
    """Every key under `prefix`, in the order the service returned them, following the token."""
    out: list[str] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        out += [o["Key"] for o in page.get("Contents") or []]
    return out


def _all_bucket_names(s3, **kwargs) -> list[str]:
    """Every bucket in the account, following ContinuationToken (ListBuckets paginates)."""
    names: list[str] = []
    token = None
    while True:
        resp = s3.list_buckets(**kwargs, **({"ContinuationToken": token} if token else {}))
        names += [b["Name"] for b in resp.get("Buckets") or []]
        token = resp.get("ContinuationToken")
        if not token:
            return names


def _foreign_region(home: str) -> str:
    """A second region for the location-scoped derivation; the scenario spans exactly these two."""
    # region-pinned: the scenario spans exactly us-east-1 and us-west-2; take the one not running.
    return "us-east-1" if home != "us-east-1" else "us-west-2"


def _tokens(text: str) -> set[str]:
    """The similarity's tokenizer: lowercase, split on every non-alphanumeric run."""
    return {t for t in re.split(r"[^a-z0-9]+", text.lower()) if t}


def _jaccard(a: str, b: str) -> float:
    ta, tb = _tokens(a), _tokens(b)
    union = ta | tb
    return len(ta & tb) / len(union) if union else 0.0


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
