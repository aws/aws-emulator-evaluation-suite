"""create-key-empty-tag-value-kept-and-replaced-by-tag-resource."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-key-empty-tag-value-kept-and-replaced-by-tag-resource"
GROUP = "create-key-tags"
SERVICES = ["kms"]


def _schedule_deletion(kms, key_id: str) -> None:
    """Schedule the key for deletion; an already-pending key counts only after a read shows it."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
            if state == "PendingDeletion":
                return
        raise


def _tag_pairs(kms, key_id: str) -> list:
    """Every (key, value) pair ListResourceTags returns, across pages, in the order returned."""
    pairs, marker = [], None
    while True:
        page = kms.list_resource_tags(KeyId=key_id, **({"Marker": marker} if marker else {}))
        pairs.extend((t["TagKey"], t["TagValue"]) for t in page["Tags"])
        if not page.get("Truncated"):
            return pairs
        marker = page["NextMarker"]


def _pairs_when(kms, key_id: str, want: set, budget_s: float = 30.0) -> list:
    """Read the tag pairs until their set equals ``want`` or the budget ends; return the last read."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _tag_pairs(kms, key_id)
        if set(got) == want or time.monotonic() > deadline:
            return got
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CreateKey tag whose value is the empty string is stored as "" beside a non-empty one, and a
    later TagResource with the same tag key replaces that value in place rather than adding a tag.

    Reference: https://docs.aws.amazon.com/kms/latest/APIReference/API_CreateKey.html
    """
    kms = ctx.client("kms")
    name = ctx.unique_name("sim2real-kms-emptytag-")
    blank_key = "sim2real-blank"

    meta = kms.create_key(
        Description=name,
        Tags=[{"TagKey": "sim2real", "TagValue": name}, {"TagKey": blank_key, "TagValue": ""}],
    )["KeyMetadata"]
    key_id = meta["KeyId"]
    ctx.on_cleanup(lambda k=key_id: _schedule_deletion(kms, k))
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", key_id), f"CreateKey returned KeyId {key_id!r}"
    assert re.fullmatch(
        rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(key_id)}", meta["Arn"]
    ), f"CreateKey returned Arn {meta['Arn']!r}"

    created = _pairs_when(kms, key_id, {("sim2real", name), (blank_key, "")})
    assert sorted(created) == sorted([("sim2real", name), (blank_key, "")]), (
        f"tags read back after CreateKey were {created!r}; expected the blank value kept as ''"
    )

    kms.tag_resource(KeyId=key_id, Tags=[{"TagKey": blank_key, "TagValue": "filled"}])
    replaced = _pairs_when(kms, key_id, {("sim2real", name), (blank_key, "filled")})
    assert sorted(replaced) == sorted([("sim2real", name), (blank_key, "filled")]), (
        f"after TagResource on the same tag key the tags were {replaced!r}; expected one entry per key"
    )

    kms.tag_resource(KeyId=key_id, Tags=[{"TagKey": blank_key, "TagValue": ""}])
    blanked = _pairs_when(kms, key_id, {("sim2real", name), (blank_key, "")})
    assert sorted(blanked) == sorted([("sim2real", name), (blank_key, "")]), (
        f"setting the value back to '' through TagResource left the tags as {blanked!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
