
"""s3-pab-cli-text-query-prints-the-four-flags-in-member-order."""

from __future__ import annotations

import subprocess

from behavioral_harness import tags

CHECK = "s3-pab-cli-text-query-prints-the-four-flags-in-member-order"
GROUP = "public-access-block-audit"
SERVICES = ["s3"]

#: The four members in API order; a non-boolean member would print None or drop, shifting columns.
_QUERY = ("PublicAccessBlockConfiguration.[BlockPublicAcls,IgnorePublicAcls,BlockPublicPolicy,"
          "RestrictPublicBuckets]")
_ALL_TRUE = "True\tTrue\tTrue\tTrue"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """`get-public-access-block --output text` prints the four flags as one tab-separated line in
    member order: all True when fully blocked, BlockPublicAcls False when the put omitted it."""
    from fidelity_tests_runner import require_tools

    require_tools("aws")
    s3 = ctx.client("s3")
    full = _new_bucket(ctx, s3, "sim2real-scn-pab-cli-")
    partial = _new_bucket(ctx, s3, "sim2real-scn-pab-cli-")
    _put_pab(s3, partial, IgnorePublicAcls=True, BlockPublicPolicy=True, RestrictPublicBuckets=True)

    lines = {b: _cli_flags(ctx, b) for b in (full, partial)}
    assert lines[full] == _ALL_TRUE, (
        f"the fully blocked bucket must print exactly {_ALL_TRUE!r}; the CLI printed {lines[full]!r}"
    )
    assert lines[partial] == "False\tTrue\tTrue\tTrue", (
        f"the three-member bucket must print BlockPublicAcls first as False and the other three True, "
        f"tab-separated; the CLI printed {lines[partial]!r}"
    )

    deviant = [b for b, line in lines.items() if line != _ALL_TRUE]
    assert deviant == [partial], (
        f"the case-match must single out exactly the three-member bucket; it singled out "
        f"{deviant!r} from {lines!r}"
    )


def _cli_flags(ctx, bucket: str) -> str:
    """Run get-public-access-block through the CLI; return stdout without the trailing newline."""
    ctx.verify_account_safety()
    proc = subprocess.run(
        ["aws", "s3api", "get-public-access-block", "--bucket", bucket, "--query", _QUERY,
         "--output", "text"],
        env=ctx.subprocess_env(), capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 0, (
        f"aws s3api get-public-access-block exited {proc.returncode} for {bucket}: {proc.stderr!r}"
    )
    return proc.stdout.rstrip("\n")


def _new_bucket(ctx, s3, prefix: str, **create_kw) -> str:
    """A uniquely-named bucket whose empty-and-delete teardown is registered immediately."""
    name = ctx.unique_name(prefix)
    params = {"Bucket": name, **create_kw}
    # us-east-1 is the one region where CreateBucket rejects an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket."""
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



_FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


def _pab(s3, bucket: str) -> dict:
    """The bucket's PublicAccessBlockConfiguration document, exactly as returned."""
    return s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]


def _put_pab(s3, bucket: str, **flags) -> None:
    """Write a PublicAccessBlockConfiguration carrying exactly the members passed."""
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=dict(flags))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
