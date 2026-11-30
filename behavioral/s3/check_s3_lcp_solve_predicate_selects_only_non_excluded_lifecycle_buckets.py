"""s3-lcp-solve-predicate-selects-only-non-excluded-lifecycle-buckets."""

from __future__ import annotations

import sys
import time

from behavioral_harness import tags

CHECK = "s3-lcp-solve-predicate-selects-only-non-excluded-lifecycle-buckets"
GROUP = "lifecycle-derivation"
SERVICES = ["s3"]

_RULE = [{"ID": "expire-30", "Status": "Enabled", "Filter": {}, "Expiration": {"Days": 30}}]
_PAUSED = [{"ID": "paused", "Status": "Disabled", "Filter": {}, "Expiration": {"Days": 30}}]


def _excluded(name: str) -> bool:
    """Bucket-name exclusion predicate: CDK asset, CloudTrail, deployments, do-not-delete."""
    return ("cdk-" in name or "cloudtrail" in name
            or name.startswith("deployments") or name.startswith("do-not-delete-"))


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Of six buckets, the name filter plus one GetBucketLifecycleConfiguration per survivor selects
    exactly the two non-excluded buckets with a configuration (live and disabled-only), never the
    plain, deleted-policy, or CloudTrail/CDK-named ones."""
    s3 = ctx.client("s3")
    base = ctx.unique_name("sim2real-lcp-dv-")
    roles = {
        "ledger": _RULE, "plain": None, "retired": _RULE, "paused": _PAUSED,
        "cloudtrail-logs": _RULE, "cdk-assets": _RULE,
    }
    names = {}
    for role, rules in roles.items():
        name = f"{base}-{role}"
        kwargs = {"Bucket": name}
        # us-east-1 only because CreateBucket refuses a LocationConstraint there; region is ctx.region.
        if ctx.region != "us-east-1":
            kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
        s3.create_bucket(**kwargs)
        ctx.on_cleanup(lambda n=name: _empty_and_delete_bucket(ctx, n))
        names[role] = name
        if rules:
            s3.put_bucket_lifecycle_configuration(Bucket=name, LifecycleConfiguration={"Rules": rules})
    s3.delete_bucket_lifecycle(Bucket=names["retired"])

    # Barrier: every bucket's lifecycle state settles before the predicate reads it once.
    want_state = {"ledger": ["expire-30"], "plain": [], "retired": [], "paused": ["paused"],
                  "cloudtrail-logs": ["expire-30"], "cdk-assets": ["expire-30"]}
    for role, ids in want_state.items():
        expect = (lambda r, ids=ids: _rule_ids(r) == ids) if ids else (
            lambda r: r == "NoSuchLifecycleConfiguration")
        _settled(lambda n=names[role]: _lifecycle(s3, n), expect,
                 description=f"the {role} bucket's lifecycle state")

    candidates = []
    for page in s3.get_paginator("list_buckets").paginate(Prefix=base):
        candidates.extend(b["Name"] for b in page["Buckets"])
    assert sorted(candidates) == sorted(names.values()), (
        f"ListBuckets(Prefix={base!r}) returned {sorted(candidates)!r}, expected {sorted(names.values())!r}"
    )
    survivors = [n for n in candidates if not _excluded(n)]
    assert sorted(survivors) == sorted(names[r] for r in ("ledger", "plain", "retired", "paused")), (
        f"the name filter kept {sorted(survivors)!r}"
    )
    matches = sorted(n for n in survivors if _is_config(_lifecycle(s3, n)))
    expected = sorted([names["ledger"], names["paused"]])
    assert matches == expected, (
        f"the derivation selected {matches!r}, expected {expected!r} (the live policy and the "
        f"disabled-only one; never the plain or the deleted-policy bucket)"
    )



def _make_bucket(ctx, prefix: str = "sim2real-lcp-", *, versioned: bool = False) -> str:
    """Create a bucket under a minted name and register its teardown BEFORE anything else runs."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is named only because CreateBucket REFUSES a LocationConstraint there; the bucket
    # is always created in ctx.region.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    if versioned:
        s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    return bucket


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket;
    raise on any failure but NoSuchBucket."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


def _lifecycle(s3, bucket: str):
    """The bucket's GetBucketLifecycleConfiguration body, or the error CODE it answered with."""
    from botocore.exceptions import ClientError

    try:
        resp = s3.get_bucket_lifecycle_configuration(Bucket=bucket)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    resp.pop("ResponseMetadata", None)
    return resp


def _settled(probe, predicate, *, description: str, timeout_s: float = 90.0,
             interval_s: float = 1.0, streak: int = 5):
    """Poll until `streak` consecutive reads satisfy predicate; return the last read.
    Lifecycle reads are eventually consistent and not monotonic: after a PUT or DELETE they can
    alternate between the new value and an older one, so one matching read is not convergence."""
    deadline = time.monotonic() + timeout_s
    run, last = 0, None
    while time.monotonic() < deadline:
        last = probe()
        run = run + 1 if predicate(last) else 0
        if run >= streak:
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not settled within {timeout_s}s. Last read: {last!r}")


def _is_config(read) -> bool:
    return isinstance(read, dict) and "Rules" in read


def _rule_ids(read) -> list:
    return [r.get("ID") for r in read["Rules"]] if _is_config(read) else []


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
