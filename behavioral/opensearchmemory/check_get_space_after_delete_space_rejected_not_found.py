"""get-space-after-delete-space-rejected-not-found."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'get-space-after-delete-space-rejected-not-found'
GROUP = 'lifecycle'
SERVICES = ['opensearchmemory']

_SPACE_ID = re.compile(r"^sp-[a-f0-9]{12}$")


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


def _settle(ctx, osm, space_id: str, budget_s: float = 900.0) -> str:
    """Poll GetSpace until the space leaves CREATING/UPDATING; return the status it settled on."""
    deadline = time.monotonic() + min(budget_s, max(_left(ctx, budget_s) - 120.0, 30.0))
    while True:
        status = osm.get_space(spaceId=space_id)["status"]
        if status not in ("CREATING", "UPDATING"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"space still {status!r} when the wait ran out")
        time.sleep(2)


def _gone_code(osm, space_id: str, budget_s: float) -> tuple[str, str]:
    """Poll GetSpace until it is refused; return that refusal's (code, message)."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = osm.get_space(spaceId=space_id)["status"]
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        if status not in ("DELETING", "DELETED"):
            raise AssertionError(f"a deleted space reads back as {status!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"space still {status!r} after {budget_s:.0f}s of deletion")
        time.sleep(2)


def _remove(ctx, osm, space_id: str) -> None:
    """Delete the space once it can be deleted, and wait until GetSpace no longer finds it."""
    try:
        if _settle(ctx, osm, space_id, budget_s=600.0) != "DELETING":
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


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once DeleteSpace finishes, GetSpace and UpdateSpace on the space are refused as not found
    and ListSpaces stops listing it: a deleted space is gone, not merely marked.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/memory-spaces.html
    """
    osm = ctx.client("opensearchmemory")
    name = ctx.unique_name("sim2real-osm-del-")

    created = osm.create_space(name=name, tags=[{"key": "sim2real", "value": CHECK}])
    space_id = created["spaceId"]
    ctx.on_cleanup(lambda sid=space_id: _remove(ctx, osm, sid))
    assert _SPACE_ID.match(space_id), f"spaceId {space_id!r} is not sp- and 12 hex digits"
    assert created["status"] in ("CREATING", "ACTIVE"), f"create answered {created['status']!r}"

    settled = _settle(ctx, osm, space_id)
    assert settled == "ACTIVE", f"the new space settled on {settled!r}, expected 'ACTIVE'"
    before = osm.get_space(spaceId=space_id)
    assert before["spaceId"] == space_id and before["name"] == name, (
        f"GetSpace before the delete named {before.get('name')!r}, expected {name!r}"
    )

    first = osm.delete_space(spaceId=space_id)
    assert first["spaceId"] == space_id, f"DeleteSpace answered for {first['spaceId']!r}"
    assert first["status"] in ("DELETING", "DELETED"), (
        f"DeleteSpace answered {first['status']!r}, not DELETING or DELETED"
    )

    code, message = _gone_code(osm, space_id, min(900.0, max(_left(ctx, 900.0) - 60.0, 30.0)))
    assert (code, message) == ("ResourceNotFoundException", f"Space not found: {space_id}"), (
        f"GetSpace on the deleted space answered {(code, message)!r}"
    )

    got = _refusal(lambda: osm.update_space(spaceId=space_id, eventExpiryDays=30))
    assert got == ("ResourceNotFoundException", f"Space not found: {space_id}"), (
        f"UpdateSpace on the deleted space answered {got!r}"
    )

    deadline = time.monotonic() + 120
    while True:
        listed = [
            s["spaceId"]
            for page in osm.get_paginator("list_spaces").paginate()
            for s in page["spaces"]
            if s["spaceId"] == space_id
        ]
        if not listed:
            break
        if time.monotonic() > deadline:
            raise AssertionError("ListSpaces still lists the space after GetSpace stopped finding it")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
