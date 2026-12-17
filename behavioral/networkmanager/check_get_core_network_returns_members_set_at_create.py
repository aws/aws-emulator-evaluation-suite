"""get-core-network-returns-members-set-at-create."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-core-network-returns-members-set-at-create"
GROUP = "core-networks"
SERVICES = ["networkmanager"]

_NOT_FOUND = "ResourceNotFoundException"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found`` codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(ctx, read, done, what: str, cap_s: float = 300.0):
    """Re-read ``read()`` every 2 s until ``done`` accepts it; raise naming ``what`` at the deadline."""
    left = ctx.time_left()
    left = 600.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(cap_s, left - 60.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen; last read {value!r}")
        time.sleep(2)


def _core_state(nm, core_id: str) -> str:
    try:
        return nm.get_core_network(CoreNetworkId=core_id)["CoreNetwork"]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _NOT_FOUND:
            return "ABSENT"
        raise


def _drop_core(ctx, nm, core_id: str) -> None:
    nm.delete_core_network(CoreNetworkId=core_id)
    _wait_for(ctx, lambda: _core_state(nm, core_id), lambda s: s == "ABSENT",
              f"core network {core_id} deletion")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetCoreNetwork returns the Description, GlobalNetworkId and Tags that CreateCoreNetwork was
    given, each with the value sent, and ListTagsForResource on its ARN reads the same tags.

    Reference: https://docs.aws.amazon.com/networkmanager/latest/APIReference/API_CreateCoreNetwork.html
    """
    nm = ctx.client("networkmanager")

    gn_id = nm.create_global_network(
        Description=ctx.unique_name("sim2real-cn-members-"), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["GlobalNetwork"]["GlobalNetworkId"]
    ctx.on_cleanup(_teardown(lambda: nm.delete_global_network(GlobalNetworkId=gn_id), _NOT_FOUND))
    assert re.fullmatch(r"global-network-[0-9a-f]{8,17}", gn_id), f"global network id {gn_id!r}"

    description = ctx.unique_name("sim2real-core-")
    sent_tags = [
        {"Key": "sim2real", "Value": CHECK},
        {"Key": "tier", "Value": "branch backbone"},
        {"Key": "cost-center", "Value": "4410"},
    ]
    created = nm.create_core_network(
        GlobalNetworkId=gn_id, Description=description, Tags=sent_tags
    )["CoreNetwork"]
    core_id = created["CoreNetworkId"]
    ctx.on_cleanup(_teardown(lambda: _drop_core(ctx, nm, core_id), _NOT_FOUND))
    assert re.fullmatch(r"core-network-[0-9a-f]{8,17}", core_id), f"core network id {core_id!r}"
    core_arn = created["CoreNetworkArn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:networkmanager::{ctx.account}:core-network/{core_id}", core_arn), (
        f"core network ARN has the wrong form: {core_arn!r}"
    )

    _wait_for(ctx, lambda: _core_state(nm, core_id), lambda s: s == "AVAILABLE", "core network AVAILABLE")
    got = nm.get_core_network(CoreNetworkId=core_id)["CoreNetwork"]

    def by_key(tag_list):
        return {t["Key"]: t["Value"] for t in tag_list}

    assert got["CoreNetworkId"] == core_id, f"GetCoreNetwork answered for {got['CoreNetworkId']!r}"
    assert got["CoreNetworkArn"] == core_arn, "GetCoreNetwork ARN differs from the create's"
    assert got["GlobalNetworkId"] == gn_id, f"GlobalNetworkId read back as {got['GlobalNetworkId']!r}"
    assert got.get("Description") == description, (
        f"Description read back as {got.get('Description')!r}, sent {description!r}"
    )
    assert by_key(got.get("Tags", [])) == by_key(sent_tags), (
        f"Tags read back as {got.get('Tags')!r}, sent {sent_tags!r}"
    )
    assert len(got.get("Tags", [])) == len(sent_tags), f"a tag was repeated: {got.get('Tags')!r}"

    listed = nm.list_tags_for_resource(ResourceArn=core_arn)["TagList"]
    assert by_key(listed) == by_key(sent_tags), (
        f"ListTagsForResource read {listed!r}, sent {sent_tags!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
