"""network-tags-merge-overwrite-and-untag."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "network-tags-merge-overwrite-and-untag"
GROUP = "tagging"
SERVICES = ["wickr"]


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tags_until(wickr, arn: str, want: dict, ctx) -> dict:
    """Poll ListTagsForResource until it equals ``want``; return the last read."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30)))
    while True:
        seen = wickr.list_tags_for_resource(arn=arn)["tags"]
        if seen == want or time.monotonic() > deadline:
            return seen
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """TagResource merges into a network's create-time tags and overwrites a key it repeats;
    UntagResource removes the named keys, ignores an absent one, and GetNetwork shows the result.
    """
    # Wickr's admin API is served only from us-east-1.
    wickr = ctx.client("wickr", region="us-east-1")

    created = wickr.create_network(
        networkName=ctx.unique_name("sim2real-wkt")[:20],
        accessLevel="STANDARD",
        tags={"sim2real": CHECK, "tier": "initial"},
    )
    network_id = created["networkId"]
    ctx.on_cleanup(_teardown(lambda: wickr.delete_network(networkId=network_id),
                             "ResourceNotFoundError"))
    assert re.fullmatch(r"[0-9]{8}", network_id), f"networkId is not 8 digits: {network_id!r}"

    arn = wickr.get_network(networkId=network_id)["networkArn"]
    # The admin API's own Region, as the client above.
    pattern = rf"arn:[^:]+:wickr:us-east-1:{ctx.account}:network/{re.escape(network_id)}"
    assert re.fullmatch(pattern, arn), (
        f"networkArn has an unexpected form: {arn!r}"
    )

    start = _tags_until(wickr, arn, {"sim2real": CHECK, "tier": "initial"}, ctx)
    assert start == {"sim2real": CHECK, "tier": "initial"}, f"create-time tags read back {start!r}"

    wickr.tag_resource(arn=arn, tags={"tier": "second", "owner": "team-a", "scratch": "x"})
    merged = {"sim2real": CHECK, "tier": "second", "owner": "team-a", "scratch": "x"}
    seen = _tags_until(wickr, arn, merged, ctx)
    assert seen == merged, f"after TagResource the tags were {seen!r}, expected {merged!r}"

    wickr.untag_resource(arn=arn, tagKeys=["scratch", "never-set"])
    remaining = {"sim2real": CHECK, "tier": "second", "owner": "team-a"}
    seen = _tags_until(wickr, arn, remaining, ctx)
    assert seen == remaining, f"after UntagResource the tags were {seen!r}, expected {remaining!r}"

    network_tags = wickr.get_network(networkId=network_id).get("tags")
    assert network_tags == remaining, f"GetNetwork reported tags {network_tags!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
