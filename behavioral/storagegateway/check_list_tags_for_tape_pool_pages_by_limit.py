"""list-tags-for-tape-pool-pages-by-limit."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-tags-for-tape-pool-pages-by-limit"
GROUP = "tagging"
SERVICES = ["storagegateway"]

_SEEDED = {"sim2real": CHECK, "shelf": "north", "rotation": "weekly", "owner": "archive", "tier": ""}


def _remove_pool(sgw, pool_arn: str) -> None:
    """DeleteTapePool, returning quietly only when the pool is already gone."""
    try:
        sgw.delete_tape_pool(PoolARN=pool_arn)
    except ClientError as exc:
        if exc.response["Error"].get("Message") == "The specified pool was not found.":
            return
        raise


def _unpaged(sgw, pool_arn: str) -> dict:
    page = sgw.list_tags_for_resource(ResourceARN=pool_arn)
    return {t["Key"]: t["Value"] for t in page["Tags"]}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListTagsForResource with Limit returns at most that many tags per page, and following Marker
    until it is absent or stops advancing yields every tag on the tape pool exactly once.

    Reference: https://docs.aws.amazon.com/storagegateway/latest/APIReference/API_ListTagsForResource.html
    """
    sgw = ctx.client("storagegateway")
    name = ctx.unique_name("sim2realtagpage")
    resp = sgw.create_tape_pool(
        PoolName=name,
        StorageClass="GLACIER",
        Tags=[{"Key": k, "Value": v} for k, v in _SEEDED.items()],
    )
    pool_arn = resp["PoolARN"]
    ctx.on_cleanup(lambda a=pool_arn: _remove_pool(sgw, a))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:storagegateway:{re.escape(ctx.region)}:{ctx.account}:tapepool/pool-[0-9A-Z]+",
        pool_arn,
    ), f"PoolARN {pool_arn!r} is not a tape pool ARN in this account and Region"

    wait_s = max(20.0, min(90.0, (ctx.time_left() or 120.0) - 30.0))
    stop = time.monotonic() + wait_s
    whole = _unpaged(sgw, pool_arn)
    while whole != _SEEDED:
        assert time.monotonic() < stop, f"the pool's tags never read back as {_SEEDED!r}: {whole!r}"
        time.sleep(1.0)
        whole = _unpaged(sgw, pool_arn)

    pages: list[list[str]] = []
    collected: list[tuple[str, str]] = []
    request = {"ResourceARN": pool_arn, "Limit": 2}
    for _ in range(len(_SEEDED) + 2):
        page = sgw.list_tags_for_resource(**request)
        assert page["ResourceARN"] == pool_arn, f"page answered for {page['ResourceARN']!r}"
        keys = [t["Key"] for t in page["Tags"]]
        assert len(keys) <= 2, f"a Limit=2 page carried {len(keys)} tags: {keys!r}"
        pages.append(keys)
        collected.extend((t["Key"], t["Value"]) for t in page["Tags"])
        marker = page.get("Marker")
        # A Marker equal to the one just sent repeats the final page, so the listing ends there.
        if not marker or marker == request.get("Marker"):
            break
        request["Marker"] = marker
    else:
        raise AssertionError(f"Marker never ran out after {len(pages)} pages: {pages!r}")

    assert len(pages) >= 3, f"five tags at Limit=2 came back in {len(pages)} page(s): {pages!r}"
    keys_seen = [k for k, _ in collected]
    assert len(keys_seen) == len(set(keys_seen)), f"a tag repeated across pages: {pages!r}"
    assert dict(collected) == _SEEDED, f"paged tags {dict(collected)!r} differ from {_SEEDED!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
