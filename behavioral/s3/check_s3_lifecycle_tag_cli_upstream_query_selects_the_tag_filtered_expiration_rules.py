"""s3-lifecycle-tag-cli-upstream-query-selects-the-tag-filtered-expiration-rules."""

from __future__ import annotations

import sys
import time
import json
import subprocess

from fidelity_tests_runner import require_tools

from behavioral_harness import tags

CHECK = "s3-lifecycle-tag-cli-upstream-query-selects-the-tag-filtered-expiration-rules"
GROUP = "lifecycle-tag-derivation"
SERVICES = ["s3"]

#: Lifecycle configuration is eventually consistent in TWO views that converge separately:
#: GetBucketLifecycleConfiguration can return the new rules while HeadObject still stamps objects
#: from the previous rule set, for up to ~235 s. Every read is therefore polled to its condition
#: within this deadline rather than asserted on first sight.
_PROPAGATION_DEADLINE_S = 600.0

#: The tag filter of the lifecycle rule under test.
_TAG = {"Key": "shouldDelete", "Value": "true"}

#: The JMESPath filter and tag-key projection a CLI solution uses.
_UPSTREAM_FILTER = (
    "Rules[?Expiration.Days != null && (Filter.Tag != null || Filter.And.Tags != null)]"
)
_UPSTREAM_KEY_PROJECTION = ".[Filter.Tag.Key, Filter.And.Tags[0].Key][0] | [?@ != null] | [0]"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A client-side AWS CLI JMESPath query selects exactly the two tag-filtered expiration rules.
    Of Filter.Tag and And.Tags expirations, a prefix expiration and a tag transition, it yields
    the first two IDs in order, and the key projection prints shouldDelete.
    """
    require_tools("aws")
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-lct-")
    rules = [
        {
            "ID": "tag-expire",
            "Status": "Enabled",
            "Filter": {"Tag": _TAG},
            "Expiration": {"Days": 1},
        },
        {
            "ID": "and-expire",
            "Status": "Enabled",
            "Filter": {"And": {"Tags": [{"Key": "a", "Value": "1"}, {"Key": "b", "Value": "2"}]}},
            "Expiration": {"Days": 4},
        },
        {
            "ID": "prefix-expire",
            "Status": "Enabled",
            "Filter": {"Prefix": "logs/"},
            "Expiration": {"Days": 7},
        },
        {
            "ID": "tag-transition",
            "Status": "Enabled",
            "Filter": {"Tag": {"Key": "c", "Value": "3"}},
            "Transitions": [{"Days": 30, "StorageClass": "GLACIER"}],
        },
    ]
    _put_rules(s3, bucket, rules)
    _await_rules(s3, bucket, [r["ID"] for r in rules], "all four rules readable")

    def cli(query: str, output: str) -> str:
        proc = subprocess.run(
            [
                "aws",
                "s3api",
                "get-bucket-lifecycle-configuration",
                "--bucket",
                bucket,
                "--region",
                ctx.region,
                "--query",
                query,
                "--output",
                output,
            ],
            capture_output=True,
            text=True,
            timeout=120,
            env=ctx.subprocess_env(),
        )
        assert proc.returncode == 0, (
            f"the CLI read must succeed; rc={proc.returncode} stderr={proc.stderr[-400:]!r}"
        )
        return proc.stdout

    ids = json.loads(cli(_UPSTREAM_FILTER + ".ID", "json"))
    assert ids == ["tag-expire", "and-expire"], (
        f"the filter must select exactly the two tag-filtered EXPIRATION rules in document "
        f"order; it selected {ids!r}"
    )
    key = cli(_UPSTREAM_FILTER + _UPSTREAM_KEY_PROJECTION, "text").strip()
    assert key == "shouldDelete", (
        f"the key extraction must print the first matching rule's tag key; it printed {key!r}"
    )


def _poll(
    probe, predicate, *, timeout_s=_PROPAGATION_DEADLINE_S, interval_s=2.0, description="condition"
):
    """Poll probe() until predicate(result) holds; return the result, or fail quoting the last one."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _new_bucket(ctx, s3, prefix: str) -> str:
    """A fresh bucket under ctx.unique_name, its cleanup registered before anything lands in it."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is named only because it is the one region that REFUSES an explicit
    # LocationConstraint; every other region requires it. The check runs in ctx.region.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete(s3, bucket))
    return bucket


def _empty_and_delete(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; a failure raises."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])
            ]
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


def _put_rules(s3, bucket: str, rules: list[dict], **kwargs) -> dict:
    """PutBucketLifecycleConfiguration with exactly `rules`; returns the response minus metadata."""
    resp = s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": rules}, **kwargs
    )
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


def _read(s3, bucket: str) -> dict:
    """The GetBucketLifecycleConfiguration body minus metadata, or {"_error": <code>} on a refusal.

    Returned rather than raised so a poll can wait through NoSuchLifecycleConfiguration.
    """
    from botocore.exceptions import ClientError

    try:
        resp = s3.get_bucket_lifecycle_configuration(Bucket=bucket)
    except ClientError as exc:
        return {"_error": exc.response["Error"]["Code"]}
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


def _await_rules(s3, bucket: str, want_ids: list[str], description: str) -> list[dict]:
    """Poll until the stored rule set has exactly `want_ids` (sorted); return the rules sorted by ID."""
    body = _poll(
        lambda: _read(s3, bucket),
        lambda b: sorted(r.get("ID") for r in b.get("Rules") or []) == sorted(want_ids),
        description=description,
    )
    return sorted(body["Rules"], key=lambda r: r["ID"])


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
