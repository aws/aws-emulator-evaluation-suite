"""add-tags-to-tape-pool-merges-and-overwrites-values."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-tags-to-tape-pool-merges-and-overwrites-values"
GROUP = "tagging"
SERVICES = ["storagegateway"]


def _drop_pool(sgw, arn: str) -> None:
    """Delete the tape pool; only the refusal for a pool already gone is tolerated."""
    try:
        sgw.delete_tape_pool(PoolARN=arn)
    except ClientError as exc:
        err = exc.response["Error"]
        if (err["Code"], err.get("Message")) == (
            "InvalidGatewayRequestException", "The specified pool was not found."
        ):
            return
        raise


def _tag_map(sgw, arn: str) -> dict:
    """Every tag on ``arn``, following Marker to the last page."""
    found: dict = {}
    kwargs = {"ResourceARN": arn}
    while True:
        page = sgw.list_tags_for_resource(**kwargs)
        assert page["ResourceARN"] == arn, (
            f"ListTagsForResource echoed {page['ResourceARN']!r}, not the pool it was asked about"
        )
        for t in page["Tags"]:
            found[t["Key"]] = t["Value"]
        if not page.get("Marker") or page["Marker"] == kwargs.get("Marker"):
            return found
        kwargs["Marker"] = page["Marker"]


def _settle(ctx, sgw, arn: str, want: dict) -> dict:
    """Poll the pool's tags until they equal ``want``; raise quoting the last read."""
    deadline = time.monotonic() + max(20.0, min(90.0, (ctx.time_left() or 120.0) - 30.0))
    seen = _tag_map(sgw, arn)
    while seen != want:
        if time.monotonic() > deadline:
            raise AssertionError(f"tape pool tags never became {want!r}; last read {seen!r}")
        time.sleep(1.0)
        seen = _tag_map(sgw, arn)
    return seen


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """AddTagsToResource on a tape pool adds new keys, replaces the value of a key it already
    carries and keeps an empty value, leaving untouched keys as they were.

    Reference: https://docs.aws.amazon.com/storagegateway/latest/APIReference/API_AddTagsToResource.html
    """
    sgw = ctx.client("storagegateway")
    pool_name = ctx.unique_name("sim2realtagmerge")

    created = sgw.create_tape_pool(
        PoolName=pool_name,
        StorageClass="GLACIER",
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "team", "Value": "alpha"}],
    )
    pool_arn = created["PoolARN"]
    ctx.on_cleanup(lambda arn=pool_arn: _drop_pool(sgw, arn))
    arn_shape = rf"^arn:aws[a-z-]*:storagegateway:{re.escape(ctx.region)}:{ctx.account}:tapepool/pool-[0-9A-Z]+$"
    assert re.match(arn_shape, pool_arn), f"CreateTapePool returned PoolARN of unexpected shape: {pool_arn!r}"

    _settle(ctx, sgw, pool_arn, {"sim2real": CHECK, "team": "alpha"})

    added = sgw.add_tags_to_resource(
        ResourceARN=pool_arn,
        Tags=[{"Key": "team", "Value": "beta"}, {"Key": "costcenter", "Value": ""}],
    )
    assert added["ResourceARN"] == pool_arn, (
        f"AddTagsToResource echoed ResourceARN {added['ResourceARN']!r}, not the tagged pool"
    )

    final = _settle(ctx, sgw, pool_arn, {"sim2real": CHECK, "team": "beta", "costcenter": ""})
    assert final["team"] == "beta", f"the existing key kept value {final['team']!r}, expected 'beta'"
    assert final["costcenter"] == "", f"the empty tag value read back as {final['costcenter']!r}"

    pools = sgw.list_tape_pools(PoolARNs=[pool_arn])["PoolInfos"]
    assert [(p["PoolARN"], p["PoolName"], p["StorageClass"]) for p in pools] == [
        (pool_arn, pool_name, "GLACIER")
    ], f"tagging changed how the pool lists: {pools!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
