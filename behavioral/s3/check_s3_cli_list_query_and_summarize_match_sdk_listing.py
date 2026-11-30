"""s3-cli-list-query-and-summarize-match-sdk-listing."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import time

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "s3-cli-list-query-and-summarize-match-sdk-listing"
GROUP = "bucket-compare"
SERVICES = ["s3"]

# Two folders, one object each, plus an extra object in the second folder -- so the two buckets'
# object counts and total sizes genuinely differ instead of trivially matching.
_DIR1 = "mydocuments/"
_DIR2 = "yourdocuments/"
_LEAF = "sample.txt"
_SEED_BODY = b"Hello world!!."
_EXTRA_BODY = _SEED_BODY * 2


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A JMESPath-projected `list-objects-v2` and `s3 ls --summarize` report the bytes actually
    written, not merely what the SDK computed from the same response.
    """
    require_tools("aws")
    s3 = ctx.client("s3")
    b1 = _make_bucket(ctx, "sim2real-scn-cli1-")
    b2 = _make_bucket(ctx, "sim2real-scn-cli2-")

    written = {
        b1: {_DIR1 + _LEAF: _SEED_BODY},
        b2: {_DIR2 + _LEAF: _SEED_BODY, _DIR2 + "extra.txt": _EXTRA_BODY},
    }
    for bucket, keys in written.items():
        for key, body in keys.items():
            s3.put_object(Bucket=bucket, Key=key, Body=body)

    for bucket, keys in written.items():
        expected_sizes = {key: len(body) for key, body in keys.items()}
        expected_etags = {key: _md5_etag(body) for key, body in keys.items()}

        out = _aws(ctx, "s3api", "list-objects-v2", "--bucket", bucket,
                   "--query", "Contents[].[Key,Size,ETag]", "--output", "json")
        triples = [tuple(t) for t in json.loads(out)]
        sdk = [(o["Key"], o["Size"], o["ETag"]) for o in _list_all(s3, bucket)]
        assert triples == sdk and triples, (
            f"the CLI projection of {bucket} must equal the SDK listing {sdk!r}; got {triples!r}"
        )
        got_sizes = {k: sz for k, sz, _ in triples}
        got_etags = {k: et for k, _, et in triples}
        assert got_sizes == expected_sizes, (
            f"{bucket} must list the sizes of the bytes actually written {expected_sizes!r}, "
            f"independent of what the SDK echoed; got {got_sizes!r}"
        )
        assert got_etags == expected_etags, (
            f"{bucket}'s ETags must be the plain MD5 of the bytes actually written "
            f"{expected_etags!r}, independent of what the SDK echoed; got {got_etags!r}"
        )

        summary = _aws(ctx, "s3", "ls", f"s3://{bucket}", "--recursive", "--summarize")
        count = re.search(r"Total Objects:\s*(\d+)", summary)
        size = re.search(r"Total Size:\s*(\d+)", summary)
        assert count and size, f"`s3 ls --summarize` printed no totals: {summary!r}"
        expected_total = (len(keys), sum(expected_sizes.values()))
        assert (int(count.group(1)), int(size.group(1))) == expected_total, (
            f"{bucket}'s totals must be the {expected_total[0]} object(s) and {expected_total[1]} "
            f"byte(s) actually written, independent of the SDK sum; the CLI printed {summary!r}"
        )


def _aws(ctx, *argv: str) -> str:
    proc = subprocess.run(["aws", *argv], env=ctx.subprocess_env(), capture_output=True,
                          text=True, timeout=120, check=False)
    assert proc.returncode == 0, f"`aws {' '.join(argv)}` exited {proc.returncode}: {proc.stderr!r}"
    return proc.stdout


def _make_bucket(ctx, prefix: str, *, hardened: bool = True) -> str:
    """A bucket under ctx.unique_name, cleanup registered at once; optionally hardened like the estate.

    The estate's buckets are versioned, SSE-S3 by default, fully public-access-blocked and carry an
    enforce-TLS deny policy. Cleanup is registered BEFORE the hardening calls so a failure in any of
    them cannot strand the bucket.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is region-pinned S3 behaviour: there CreateBucket must OMIT LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": "behavioral"}]})
    if hardened:
        s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
        s3.put_bucket_encryption(
            Bucket=bucket,
            ServerSideEncryptionConfiguration={
                "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
            },
        )
        s3.put_public_access_block(
            Bucket=bucket,
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )
    return bucket


def _list_all(s3, bucket: str, **kwargs) -> list[dict]:
    """Every ListObjectsV2 Contents entry, paginated: page one is not the answer."""
    out: list[dict] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, **kwargs):
        out.extend(page.get("Contents") or [])
    return out


def _md5_etag(body: bytes) -> str:
    """The quoted ETag S3 gives a single-part, SSE-S3 (or unencrypted) object: its hex MD5."""
    return '"' + hashlib.md5(body).hexdigest() + '"'


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=1.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error_code(fn) -> str:
    """The AWS error code fn() raises; raises itself when the call SUCCEEDS (real AWS rejects it)."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket.

    The estate's buckets are versioned, so a plain delete_object leaves noncurrent versions behind
    and delete_bucket fails BucketNotEmpty.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])
            ]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        # NoSuchBucket: the check already deleted it as part of what it grades -- nothing leaked.
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
