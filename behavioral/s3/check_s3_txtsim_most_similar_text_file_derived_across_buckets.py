"""s3-txtsim-most-similar-text-file-derived-across-buckets."""

from __future__ import annotations

import re
import sys
import time

from behavioral_harness import tags

CHECK = "s3-txtsim-most-similar-text-file-derived-across-buckets"
GROUP = "derivation"
SERVICES = ["s3"]

#: (bucket role, key, body); each role becomes one bucket under ctx.unique_name.
SEEDS = (
    ("target", "dev_data.txt", "sample text file uploaded to S3."),
    ("hello", "example.txt", "Hello, World!"),
    ("docs", "mydocuments/sample.txt", "Hello world!!."),
    ("docs", "yourdocuments/sample.txt", "Hello world!!."),
    ("docs", "sample.csv", "Name,Age,City\nJohn,25,New York\nJane,30,London\nBob,35,Paris"),
    ("samplefile", "samplefile.txt", "Hello, this is a sample text file!"),
    ("prod", "prod_data.txt", "Production data for e-commerce system"),
    ("prod", "archive_data.txt", "Archived records from 2021 migration"),
)


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Walking every bucket, listing its .txt keys and reading each body finds exactly one file
    whose token set overlaps the target's, and it is `samplefile.txt` with its seeded content.
    """
    estate = ctx.unique_name("sim2real-txtsim-")
    buckets = {role: _make_bucket(ctx, f"{estate}-{role}") for role in dict.fromkeys(r for r, _, _ in SEEDS)}
    s3 = _s3(ctx)
    for role, key, body in SEEDS:
        s3.put_object(Bucket=buckets[role], Key=key, Body=body.encode(), ContentType="text/plain")

    # Step 1: enumerate the account's buckets (paginated), then keep only this check's own.
    listed = sorted(n for n in _all_bucket_names(s3) if n.startswith(estate + "-"))
    assert listed == sorted(buckets.values()), (
        f"ListBuckets must return all {len(buckets)} buckets this check created; under the estate "
        f"prefix it returned {listed!r}"
    )

    # Step 2: the target's one .txt file and its content.
    target_txt = [k for k in _keys(s3, buckets["target"]) if k.endswith(".txt")]
    assert target_txt == ["dev_data.txt"], (
        f"the target bucket must hold exactly one .txt key, 'dev_data.txt'; it lists {target_txt!r}"
    )
    target = s3.get_object(Bucket=buckets["target"], Key=target_txt[0])["Body"].read().decode()
    assert target == "sample text file uploaded to S3.", (
        f"the target file's content must round-trip byte for byte; GetObject returned {target!r}"
    )

    # Step 3: every OTHER bucket's .txt keys, read and scored.
    scores: dict[tuple[str, str], float] = {}
    bodies: dict[tuple[str, str], str] = {}
    for name in listed:
        if name == buckets["target"]:
            continue
        for key in _keys(s3, name):
            if key.endswith(".txt"):
                bodies[(name, key)] = s3.get_object(Bucket=name, Key=key)["Body"].read().decode()
                scores[(name, key)] = _jaccard(target, bodies[(name, key)])
    want_candidates = sorted((buckets[r], k) for r, k, _ in SEEDS if r != "target" and k.endswith(".txt"))
    assert sorted(scores) == want_candidates, (
        f"the walk must reach all {len(want_candidates)} candidate .txt objects (nested keys "
        f"included, the .csv excluded); it reached {sorted(scores)!r}"
    )

    best = max(scores, key=lambda bk: scores[bk])
    assert best == (buckets["samplefile"], "samplefile.txt"), (
        f"the most similar file must be samplefile.txt in {buckets['samplefile']!r}; the walk chose "
        f"{best!r} with scores {scores!r}"
    )
    assert bodies[best] == "Hello, this is a sample text file!", (
        f"the winning file's content must be its seeded body; GetObject returned {bodies[best]!r}"
    )
    assert abs(scores[best] - 3 / 10) < 1e-9, (
        f"target and winner share exactly {{sample, text, file}} out of 10 distinct tokens, so the "
        f"score must be 0.3; it computed {scores[best]!r} from {bodies[best]!r}"
    )
    nonzero = sorted(bk for bk, s in scores.items() if s > 0)
    assert nonzero == [best], (
        f"exactly one candidate shares any token with the target; these scored above zero: "
        f"{[(bk, scores[bk]) for bk in nonzero]!r}"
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
    """Lowercase tokens, split on every non-alphanumeric run."""
    return {t for t in re.split(r"[^a-z0-9]+", text.lower()) if t}


def _jaccard(a: str, b: str) -> float:
    ta, tb = _tokens(a), _tokens(b)
    union = ta | tb
    return len(ta & tb) / len(union) if union else 0.0


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
