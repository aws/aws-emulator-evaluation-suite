"""update-context-merges-properties-and-removes-named-keys."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-context-merges-properties-and-removes-named-keys"
GROUP = "lineage"
SERVICES = ["sagemaker"]

_ARN = re.compile(r"^arn:aws[a-z-]*:sagemaker:[a-z0-9-]+:[0-9]{12}:context/(.+)$")


def _gone_ok(undo, *codes: str):
    """Cleanup that treats only the listed codes as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _settle(ctx, read, want, what: str):
    """Re-read until ``want(result)`` holds; raise with the last result when the wait runs out."""
    left = ctx.time_left()
    wait_budget_s = min(60.0, max(10.0, left - 30.0)) if left is not None else 60.0
    end = time.monotonic() + wait_budget_s
    while True:
        got = read()
        if want(got):
            return got
        if time.monotonic() > end:
            raise AssertionError(f"{what} never held within {wait_budget_s:.0f}s; last read {got!r}")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateContext answers the context's own ARN and replaces the description; sent properties
    replace their keys' values beside the unsent ones, and PropertiesToRemove drops only named keys.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_UpdateContext.html
    """
    sm = ctx.client("sagemaker")
    name = ctx.unique_name("sim2real-ctxupd-")

    created = sm.create_context(
        ContextName=name,
        Source={"SourceUri": f"s3://{name}/source/manifest.json", "SourceType": "S3"},
        ContextType="Endpoint",
        Description="first description",
        Properties={"stage": "raw", "owner": "team-a"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone_ok(lambda: sm.delete_context(ContextName=name), "ResourceNotFound"))
    arn = created["ContextArn"]
    m = _ARN.match(arn)
    assert m and m.group(1) == name, f"CreateContext answered an ARN of unexpected shape: {arn!r}"

    updated = sm.update_context(
        ContextName=name, Description="second description",
        Properties={"stage": "curated", "tier": "gold"},
    )
    assert updated["ContextArn"] == arn, (
        f"UpdateContext answered {updated['ContextArn']!r}, not the context's own ARN"
    )

    after = _settle(
        ctx,
        lambda: sm.describe_context(ContextName=name),
        lambda d: d.get("Description") == "second description",
        "the updated description",
    )
    assert after["ContextArn"] == arn, f"DescribeContext ARN changed to {after['ContextArn']!r}"
    merged = {"owner": "team-a", "stage": "curated", "tier": "gold"}
    assert after.get("Properties") == merged, (
        f"after sending stage=curated and tier=gold over stage=raw and owner=team-a the context "
        f"holds {after.get('Properties')!r}, expected {merged!r}"
    )
    assert after["ContextType"] == "Endpoint", f"ContextType moved to {after['ContextType']!r}"
    assert after["Source"]["SourceUri"] == f"s3://{name}/source/manifest.json", (
        f"Source moved to {after['Source']!r}"
    )
    assert after["LastModifiedTime"] >= after["CreationTime"], (
        f"LastModifiedTime {after['LastModifiedTime']!r} precedes CreationTime "
        f"{after['CreationTime']!r}"
    )

    removed = sm.update_context(ContextName=name, PropertiesToRemove=["tier", "owner"])
    assert removed["ContextArn"] == arn, f"second UpdateContext answered {removed['ContextArn']!r}"
    final = _settle(
        ctx,
        lambda: sm.describe_context(ContextName=name),
        lambda d: "tier" not in d["Properties"] and "owner" not in d["Properties"],
        "removal of properties 'tier' and 'owner'",
    )
    assert final["Properties"] == {"stage": "curated"}, (
        f"after removing tier and owner the context holds {final['Properties']!r}, "
        f"expected only stage=curated"
    )
    assert final.get("Description") == "second description", (
        f"an update that sent no Description changed it to {final.get('Description')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
