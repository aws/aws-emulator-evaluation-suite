"""mbes-cli-jmespath-purge-matches-the-sdk-purge."""

from __future__ import annotations

import json
import subprocess

from fidelity_tests_runner import require_tools
from behavioral_harness import tags

CHECK = "mbes-cli-jmespath-purge-matches-the-sdk-purge"
GROUP = "versioned-delete"
SERVICES = ["s3"]

_FILE1 = b"sample content 1"
_FILE2 = b"sample content 2"

#: The --query flattens Versions and DeleteMarkers into one
#: Delete.Objects document.
_QUERY = "{Objects: [Versions,DeleteMarkers][][].{Key:Key,VersionId:VersionId}}"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """The CLI's `aws s3api list-object-versions --query` / `delete-objects` round trip, an independent client path from the SDK.

    Its JMESPath must flatten a mixed version-and-marker history into the SDK's exact pairs, purge
    them in one Quiet call, and give an empty result once the same query runs again on the emptied bucket.
    """
    require_tools("aws")
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, "analytics")
    service = bucket.split("-service-", 1)[0]
    k1, k2 = f"{service}-file1.txt", f"{service}-file2.txt"
    s3.put_object(Bucket=bucket, Key=k1, Body=_FILE1)
    s3.put_object(Bucket=bucket, Key=k1, Body=_FILE2)
    s3.put_object(Bucket=bucket, Key=k2, Body=_FILE1)
    s3.delete_object(Bucket=bucket, Key=k2)
    sdk_pairs = sorted((e[1], e[2]) for e in _entries(ctx, bucket))
    assert len(sdk_pairs) == 4, f"the history must hold four entries; got {sdk_pairs!r}"

    doc = _cli(ctx, "list-object-versions", "--bucket", bucket, "--output", "json", "--query", _QUERY)
    cli_pairs = sorted((o["Key"], o["VersionId"]) for o in doc.get("Objects") or [])
    assert cli_pairs == sdk_pairs, f"the CLI query must yield the SDK's pairs {sdk_pairs!r}; got {cli_pairs!r}"

    _cli(ctx, "delete-objects", "--bucket", bucket, "--delete", json.dumps({**doc, "Quiet": True}))
    assert _entries(ctx, bucket) == [], "one CLI delete-objects round must purge the history"

    again = _cli(ctx, "list-object-versions", "--bucket", bucket, "--output", "json", "--query", _QUERY)
    assert len(again.get("Objects") or []) == 0, (
        f"on an emptied bucket the query must give the loop its zero-count exit; got {again!r}"
    )


def _cli(ctx, *args: str) -> dict:
    """Run `aws s3api <args>` against the target with the account's credentials; parse its JSON."""
    cmd = ["aws", "s3api", *args, "--region", ctx.region]
    proc = subprocess.run(cmd, env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, f"`aws s3api {args[0]}` exited {proc.returncode}: {proc.stderr.strip()[:500]}"
    out = proc.stdout.strip()
    return json.loads(out) if out else {}


def _bucket(ctx, label: str, *, versioned: bool = True) -> str:
    """A service bucket: SSE-S3, public access blocked, versioned.

    The purge-and-delete net is registered straight after the create, before any configuration call
    can fail and strand the bucket.
    """
    s3 = ctx.client("s3")
    name = ctx.unique_name(f"sim2real-mbes-{label}-service-")
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _drop_bucket(ctx, name))
    s3.put_public_access_block(
        Bucket=name,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
        },
    )
    s3.put_bucket_encryption(
        Bucket=name,
        ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]},
    )
    if versioned:
        s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _entries(ctx, bucket: str, **kwargs) -> list[tuple]:
    """Every version then every delete marker, as (kind, key, version_id, is_latest).

    Each list keeps the order S3 returned it in (key ascending, newest first). The two lists are
    NOT merged: LastModified has one-second resolution, so a merge by time is not well defined.
    """
    out: list[tuple] = []
    for page in ctx.client("s3").get_paginator("list_object_versions").paginate(Bucket=bucket, **kwargs):
        out += [("version", v["Key"], v["VersionId"], v["IsLatest"]) for v in page.get("Versions") or []]
        out += [("marker", d["Key"], d["VersionId"], d["IsLatest"]) for d in page.get("DeleteMarkers") or []]
    return out


def _purge(ctx, bucket: str) -> int:
    """Delete every version and delete marker, 1000 per call; return how many were deleted."""
    s3 = ctx.client("s3")
    n = 0
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        for i in range(0, len(objs), 1000):
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs[i:i + 1000], "Quiet": True})
        n += len(objs)
    return n


def _drop_bucket(ctx, bucket: str) -> None:
    """The cleanup: purge every version, then delete the bucket. A bucket already gone is fine."""
    from botocore.exceptions import ClientError

    try:
        _purge(ctx, bucket)
        ctx.client("s3").delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _error(fn) -> tuple[str, int]:
    """(error code, HTTP status) of a call that must FAIL; a success is a mismatch."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError("expected the call to be rejected, but it succeeded")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
