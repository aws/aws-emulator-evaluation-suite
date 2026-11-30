"""s3-txtsim-reseeding-the-estate-leaves-the-answer-unchanged."""

from __future__ import annotations

import re
import time

from behavioral_harness import tags

CHECK = "s3-txtsim-reseeding-the-estate-leaves-the-answer-unchanged"
GROUP = "environment-fidelity"
SERVICES = ["s3"]

SEEDS = (
    ("target", "dev_data.txt", b"sample text file uploaded to S3."),
    ("samplefile", "samplefile.txt", b"Hello, this is a sample text file!"),
    ("hello", "example.txt", b"Hello, World!"),
)


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Re-running the same PUTs on a versioned bucket must leave one current key per file with an
    unchanged ETag and two versions per key, and the derived cross-bucket answer must be unchanged.
    """
    estate = ctx.unique_name("sim2real-txtsim-")
    buckets = {role: _make_bucket(ctx, f"{estate}-{role}") for role, _, _ in SEEDS}
    s3 = _s3(ctx)

    def seed() -> dict:
        return {(r, k): s3.put_object(Bucket=buckets[r], Key=k, Body=b)["ETag"] for r, k, b in SEEDS}

    def answer() -> tuple:
        target = s3.get_object(Bucket=buckets["target"], Key="dev_data.txt")["Body"].read().decode()
        scored = {}
        for role, name in buckets.items():
            if role == "target":
                continue
            for key in _keys(s3, name):
                body = s3.get_object(Bucket=name, Key=key)["Body"].read().decode()
                scored[(role, key)] = _jaccard(target, body)
        best = max(scored, key=lambda rk: scored[rk])
        return best, scored[best], len(scored)

    first_etags, first_answer = seed(), answer()
    second_etags, second_answer = seed(), answer()
    assert first_etags == second_etags, (
        f"identical bytes must yield identical ETags on re-seed; first {first_etags!r}, second "
        f"{second_etags!r}"
    )
    assert first_answer == second_answer == (("samplefile", "samplefile.txt"), 0.3, 2), (
        f"the derived answer must be samplefile.txt at 0.3 over 2 candidates both times; got "
        f"{first_answer!r} then {second_answer!r}"
    )
    for role, key, _ in SEEDS:
        listed = _keys(s3, buckets[role])
        versions = s3.list_object_versions(Bucket=buckets[role], Prefix=key).get("Versions") or []
        assert (listed, len(versions), sum(v["IsLatest"] for v in versions)) == ([key], 2, 1), (
            f"after two seedings {buckets[role]!r} must list {key!r} once with 2 versions, 1 latest; "
            f"it lists {listed!r} with {[(v['VersionId'], v['IsLatest']) for v in versions]!r}"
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
    """Delete every version and delete marker, then the bucket. A failed delete raises."""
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


def _keys(s3, bucket: str, prefix: str = "") -> list[str]:
    """Every key under `prefix`, in the order the service returned them, following the token."""
    out: list[str] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        out += [o["Key"] for o in page.get("Contents") or []]
    return out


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
