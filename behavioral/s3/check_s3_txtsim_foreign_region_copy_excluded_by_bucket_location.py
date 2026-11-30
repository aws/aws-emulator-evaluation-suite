"""s3-txtsim-foreign-region-copy-excluded-by-bucket-location."""

from __future__ import annotations

import re
import time

from behavioral_harness import tags

CHECK = "s3-txtsim-foreign-region-copy-excluded-by-bucket-location"
GROUP = "derivation"
SERVICES = ["s3"]

TARGET_BODY = "sample text file uploaded to S3."
WINNER_BODY = "Hello, this is a sample text file!"


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A bucket in ANOTHER region holding an exact copy of the target text is listed by the
    account-wide ListBuckets but excluded by the GetBucketLocation filter, so the region-scoped
    derivation walk still answers `samplefile.txt` instead of the higher-scoring foreign decoy.
    """
    home, away = ctx.region, _foreign_region(ctx.region)
    estate = ctx.unique_name("sim2real-txtsim-")
    target = _make_bucket(ctx, f"{estate}-target")
    winner = _make_bucket(ctx, f"{estate}-samplefile")
    decoy = _make_bucket(ctx, f"{estate}-decoy", region=away)
    s3, s3_away = _s3(ctx), _s3(ctx, away)
    s3.put_object(Bucket=target, Key="dev_data.txt", Body=TARGET_BODY.encode())
    s3.put_object(Bucket=winner, Key="samplefile.txt", Body=WINNER_BODY.encode())
    s3_away.put_object(Bucket=decoy, Key="dev_data_copy.txt", Body=TARGET_BODY.encode())

    # Positive control: the decoy is real, readable in its own region, and would win unscoped.
    got = s3_away.get_object(Bucket=decoy, Key="dev_data_copy.txt")["Body"].read().decode()
    assert got == TARGET_BODY, f"the decoy must read back its body in {away}; got {got!r}"
    assert _jaccard(TARGET_BODY, got) == 1.0 > _jaccard(TARGET_BODY, WINNER_BODY), (
        "the premise is broken: the decoy must outscore the real winner when region is ignored"
    )
    listed = sorted(n for n in _all_bucket_names(s3) if n.startswith(estate + "-"))
    assert listed == sorted([target, winner, decoy]), (
        f"ListBuckets is account-wide: called in {home} it must also list the {away} decoy; under "
        f"the estate prefix it returned {listed!r}"
    )

    # The derivation: GetBucketLocation on each, null means us-east-1.
    locations = {}
    for name in listed:
        loc = s3.get_bucket_location(Bucket=name).get("LocationConstraint")
        locations[name] = loc or "us-east-1"
    assert locations == {target: home, winner: home, decoy: away}, (
        f"GetBucketLocation (null normalised to us-east-1) must report each bucket's creation "
        f"region; it reported {locations!r}"
    )
    scored = {}
    for name in listed:
        if name == target or locations[name] != home:
            continue
        for key in _keys(s3, name):
            if key.endswith(".txt"):
                scored[(name, key)] = _jaccard(
                    TARGET_BODY, s3.get_object(Bucket=name, Key=key)["Body"].read().decode())
    assert list(scored) == [(winner, "samplefile.txt")], (
        f"the region-scoped walk must consider only {winner!r}/samplefile.txt; it considered "
        f"{scored!r}"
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
    """Delete every version and delete marker, then the bucket; raise on any failure but NoSuchBucket."""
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
