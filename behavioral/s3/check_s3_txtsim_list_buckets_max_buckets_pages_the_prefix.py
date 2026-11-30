"""s3-txtsim-list-buckets-max-buckets-pages-the-prefix."""

from __future__ import annotations

import re
import time

from behavioral_harness import tags

CHECK = "s3-txtsim-list-buckets-max-buckets-pages-the-prefix"
GROUP = "derivation"
SERVICES = ["s3"]


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """ListBuckets with MaxBuckets=1 over a three-bucket prefix returns one bucket per page in name
    order with a ContinuationToken on every page but the last, and GetObject against each bucket
    the walk discovered rounds its seeded text back byte for byte."""
    estate = ctx.unique_name("sim2real-txtsim-")
    names = sorted(_make_bucket(ctx, f"{estate}-{suffix}", harden=False) for suffix in ("a", "b", "c"))
    s3 = _s3(ctx)
    bodies = {name: f"text contents for {name}" for name in names}
    for name in names:
        s3.put_object(Bucket=name, Key="dev_data.txt", Body=bodies[name].encode(), ContentType="text/plain")

    pages: list[list[str]] = []
    tokens: list[bool] = []
    token = None
    for _ in range(len(names) + 2):  # bounded: a token on the last page must not spin forever
        resp = s3.list_buckets(Prefix=estate, MaxBuckets=1, **({"ContinuationToken": token} if token else {}))
        pages.append([b["Name"] for b in resp.get("Buckets") or []])
        token = resp.get("ContinuationToken")
        tokens.append(bool(token))
        if not token:
            break
    assert pages == [[n] for n in names], (
        f"MaxBuckets=1 must yield one bucket per page in name order, {[[n] for n in names]!r}; the "
        f"pages were {pages!r}"
    )
    assert tokens == [True, True, False], (
        f"every page but the last must carry a ContinuationToken; token presence per page was "
        f"{tokens!r}"
    )

    walked = [n for page in pages for n in page]
    read_back = {n: s3.get_object(Bucket=n, Key="dev_data.txt")["Body"].read().decode() for n in walked}
    assert read_back == bodies, (
        f"GetObject on every bucket the paged walk discovered must round-trip its seeded text byte "
        f"for byte; the walk's buckets read back {read_back!r}, expected {bodies!r}"
    )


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
    """Delete every version and delete marker, then the bucket. A failure raises."""
    from botocore.exceptions import ClientError

    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "NoSuchBucket":
            return
        raise RuntimeError(f"s3 bucket {bucket}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"s3 bucket {bucket}: {type(exc).__name__}: {exc}") from exc


def _keys(s3, bucket: str, prefix: str = "") -> list[str]:
    """Every key under `prefix`, in the order the service returned them, following the token."""
    out: list[str] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        out += [o["Key"] for o in page.get("Contents") or []]
    return out


def _all_bucket_names(s3, **kwargs) -> list[str]:
    """Every bucket ListBuckets returns, following ContinuationToken."""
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
