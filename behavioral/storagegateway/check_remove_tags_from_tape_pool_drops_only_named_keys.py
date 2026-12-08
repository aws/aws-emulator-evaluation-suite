"""remove-tags-from-tape-pool-drops-only-named-keys."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "remove-tags-from-tape-pool-drops-only-named-keys"
GROUP = "tagging"
SERVICES = ["storagegateway"]


def _teardown_pool(sgw, arn: str):
    def undo() -> None:
        try:
            sgw.delete_tape_pool(PoolARN=arn)
        except ClientError as exc:
            if exc.response["Error"].get("Message") != "The specified pool was not found.":
                raise

    return undo


def _read_tags(sgw, arn: str) -> dict:
    out: dict = {}
    marker = None
    while True:
        args = {"ResourceARN": arn, **({"Marker": marker} if marker else {})}
        page = sgw.list_tags_for_resource(**args)
        out.update({t["Key"]: t["Value"] for t in page["Tags"]})
        if not page.get("Marker") or page["Marker"] == marker:
            return out
        marker = page["Marker"]


def _await_tags(ctx, sgw, arn: str, expected: dict) -> None:
    limit = time.monotonic() + max(20.0, min(90.0, (ctx.time_left() or 120.0) - 30.0))
    current = _read_tags(sgw, arn)
    while current != expected:
        if time.monotonic() >= limit:
            raise AssertionError(f"tags stayed {current!r}, expected {expected!r}")
        time.sleep(1.0)
        current = _read_tags(sgw, arn)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """RemoveTagsFromResource deletes exactly the named keys from a tape pool, keeps every other
    tag with its value, and a later AddTagsToResource can bring a removed key back.

    Reference: https://docs.aws.amazon.com/storagegateway/latest/APIReference/API_RemoveTagsFromResource.html
    """
    sgw = ctx.client("storagegateway")
    pool = ctx.unique_name("sim2realuntag")
    start = {"sim2real": CHECK, "vault": "east", "media": "lto", "retention": "long"}
    pool_arn = sgw.create_tape_pool(
        PoolName=pool, StorageClass="DEEP_ARCHIVE",
        Tags=[{"Key": k, "Value": v} for k, v in start.items()],
    )["PoolARN"]
    ctx.on_cleanup(_teardown_pool(sgw, pool_arn))
    pattern = rf"arn:aws[a-z-]*:storagegateway:{re.escape(ctx.region)}:{ctx.account}:tapepool/pool-[0-9A-Z]+"
    assert re.fullmatch(pattern, pool_arn), f"unexpected PoolARN shape {pool_arn!r}"
    _await_tags(ctx, sgw, pool_arn, start)

    removed = sgw.remove_tags_from_resource(ResourceARN=pool_arn, TagKeys=["vault", "retention"])
    assert removed["ResourceARN"] == pool_arn, (
        f"RemoveTagsFromResource echoed {removed['ResourceARN']!r} instead of the pool's ARN"
    )
    _await_tags(ctx, sgw, pool_arn, {"sim2real": CHECK, "media": "lto"})

    again = sgw.add_tags_to_resource(ResourceARN=pool_arn, Tags=[{"Key": "vault", "Value": "west"}])
    assert again["ResourceARN"] == pool_arn, f"re-adding echoed {again['ResourceARN']!r}"
    _await_tags(ctx, sgw, pool_arn, {"sim2real": CHECK, "media": "lto", "vault": "west"})

    info = sgw.list_tape_pools(PoolARNs=[pool_arn])["PoolInfos"]
    assert [(p["PoolName"], p["StorageClass"]) for p in info] == [(pool, "DEEP_ARCHIVE")], (
        f"the untagged pool lists as {info!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
