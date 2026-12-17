"""create-space-same-client-token-returns-first-space."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-space-same-client-token-returns-first-space'
GROUP = 'idempotency'
SERVICES = ['opensearchmemory']

_SPACE_ID = re.compile(r"^sp-[a-f0-9]{12}$")
_SPACE_ARN = re.compile(r"^arn:aws[a-z-]*:osm:[a-z0-9-]+:(\d{12}):space/(sp-[a-f0-9]{12})$")


def _left(ctx, default: float) -> float:
    left = ctx.time_left()
    return default if left is None else left


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call returned {got!r}")


def _until_settled(ctx, osm, space_id: str, budget_s: float = 900.0) -> str:
    """Read GetSpace until the space is neither CREATING nor UPDATING; return that status."""
    deadline = time.monotonic() + min(budget_s, max(_left(ctx, budget_s) - 120.0, 30.0))
    while True:
        status = osm.get_space(spaceId=space_id)["status"]
        if status not in ("CREATING", "UPDATING"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"space still {status!r} when the wait ran out")
        time.sleep(2)


def _drop_space(ctx, osm, space_id: str) -> None:
    """Delete the space when it allows it, then read until GetSpace answers not found."""
    try:
        if _until_settled(ctx, osm, space_id, budget_s=600.0) != "DELETING":
            osm.delete_space(spaceId=space_id)
        deadline = time.monotonic() + 600
        while osm.get_space(spaceId=space_id)["status"] in ("DELETING", "DELETED"):
            if time.monotonic() > deadline:
                raise AssertionError("space still deleting after 600s")
            time.sleep(2)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    raise AssertionError("the space left DELETING without being removed")


def _named(osm, name: str) -> list[dict]:
    """Every ListSpaces entry carrying ``name``, across all pages."""
    return [
        s
        for page in osm.get_paginator("list_spaces").paginate()
        for s in page["spaces"]
        if s["name"] == name
    ]


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A CreateSpace retried with its client token and the same parameters returns the first space
    and creates no second one; the same token with a changed parameter is refused as a conflict.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/memory-spaces.html
    """
    osm = ctx.client("opensearchmemory")
    name = ctx.unique_name("sim2real-osm-idem-")
    token = str(uuid.uuid4())
    labels = [{"key": "sim2real", "value": CHECK}]

    first = osm.create_space(name=name, eventExpiryDays=30, tags=labels, clientToken=token)
    space_id = first["spaceId"]
    ctx.on_cleanup(lambda sid=space_id: _drop_space(ctx, osm, sid))
    assert _SPACE_ID.match(space_id), f"spaceId {space_id!r} is not sp- and 12 hex digits"
    arn = _SPACE_ARN.match(first["arn"])
    assert arn and arn.group(1) == ctx.account and arn.group(2) == space_id, (
        f"space ARN {first['arn']!r} does not name this account and space {space_id!r}"
    )

    settled = _until_settled(ctx, osm, space_id)
    assert settled == "ACTIVE", f"the new space settled on {settled!r}, expected 'ACTIVE'"

    again = osm.create_space(name=name, eventExpiryDays=30, tags=labels, clientToken=token)
    for member in ("spaceId", "arn", "name", "createdAt"):
        assert again[member] == first[member], (
            f"the retried create answered {member}={again[member]!r}, the first {first[member]!r}"
        )

    deadline = time.monotonic() + 120
    while True:
        listed = _named(osm, name)
        if [s["spaceId"] for s in listed] == [space_id]:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListSpaces holds {len(listed)} space(s) named {name!r}, expected exactly the first"
            )
        time.sleep(2)

    got = _refusal(
        lambda: osm.create_space(name=name, eventExpiryDays=31, tags=labels, clientToken=token)
    )
    assert got == ("ConflictException", "clientToken reused with different request content"), (
        f"the token reused with new parameters gave {got!r}"
    )

    kept = osm.get_space(spaceId=space_id)
    assert kept.get("eventExpiryDays") == 30, (
        f"after the refused reuse the space keeps eventExpiryDays {kept.get('eventExpiryDays')!r}"
    )
    assert [s["spaceId"] for s in _named(osm, name)] == [space_id], (
        "the refused reuse left a second space with the same name"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
