"""s3-txtsim-create-bucket-without-regional-constraint-rejected."""

from __future__ import annotations

import re
import sys
import time

from behavioral_harness import tags

CHECK = "s3-txtsim-create-bucket-without-regional-constraint-rejected"
GROUP = "buckets"
SERVICES = ["s3"]


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """CreateBucket at the us-west-2 endpoint with no LocationConstraint is
    IllegalLocationConstraintException and creates nothing; naming 'us-west-2' succeeds.
    """
    s3 = _s3(ctx, "us-west-2")
    estate = ctx.unique_name("sim2real-txtsim-")
    name = f"{estate}-west"
    ctx.on_cleanup(lambda: _purge_bucket(s3, name))  # registered first, in case the reject is not

    err = _error_response(lambda: s3.create_bucket(Bucket=name))["Error"]
    code = err["Code"]
    message = err.get("Message", "")
    assert code == "IllegalLocationConstraintException", (
        f"CreateBucket at us-west-2 with no constraint returned {code!r}; real S3 returns "
        f"IllegalLocationConstraintException"
    )
    assert message == ("The unspecified location constraint is incompatible for the region specific "
                       "endpoint this request was sent to."), (
        f"IllegalLocationConstraintException must carry S3's own message; got {message!r}"
    )
    assert name not in _all_bucket_names(s3, Prefix=estate), (
        f"the rejected CreateBucket must not create {name!r}"
    )

    s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": "us-west-2"})
    loc = _poll_until(lambda: _location_or_none(s3, name), lambda v: v is not None,
                      timeout_s=60.0, description=f"{name} answers GetBucketLocation")
    assert loc == "us-west-2", f"control: the constrained bucket must report 'us-west-2'; got {loc!r}"


def _location_or_none(s3, name):
    from botocore.exceptions import ClientError

    try:
        return s3.get_bucket_location(Bucket=name).get("LocationConstraint")
    except ClientError:
        return None


class _UnexpectedSuccess(Exception):
    """The call under test did not raise. Never confusable with an error code."""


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
    """Create `name` in `region` (default: the check's region), versioned, SSE-S3 by default and
    fully public-access-blocked; its purge is registered FIRST.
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
    """Delete every version and delete marker, then the bucket. Raises on any failure but NoSuchBucket."""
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
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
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
    """Lowercase tokens, split on every non-alphanumeric run."""
    return {t for t in re.split(r"[^a-z0-9]+", text.lower()) if t}


def _jaccard(a: str, b: str) -> float:
    ta, tb = _tokens(a), _tokens(b)
    union = ta | tb
    return len(ta & tb) / len(union) if union else 0.0


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
