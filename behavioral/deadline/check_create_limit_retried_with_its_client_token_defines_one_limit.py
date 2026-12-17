"""create-limit-retried-with-its-client-token-defines-one-limit."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-limit-retried-with-its-client-token-defines-one-limit"
GROUP = "idempotency"
SERVICES = ["deadline"]

_LIMIT_ID = re.compile(r"^limit-[0-9a-f]{32}$")
_FARM_ID = re.compile(r"farm-[0-9a-f]{32}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _farm_limits(dl, farm_id: str) -> dict[str, dict]:
    found: dict[str, dict] = {}
    for page in dl.get_paginator("list_limits").paginate(farmId=farm_id):
        for item in page["limits"]:
            found.setdefault(item["limitId"], item)
    return found


def _limits_settle(dl, farm_id: str, want: set[str], budget_s: float) -> dict[str, dict]:
    """ListLimits of the farm, polled until its ids are exactly ``want``."""
    end = time.monotonic() + budget_s
    while True:
        found = _farm_limits(dl, farm_id)
        if set(found) == want or time.monotonic() > end:
            return found
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateLimit repeated with one client token and identical input answers the first limit id
    and the farm holds one limit; the same input under a new token defines a second limit.
    """
    dl = ctx.client("deadline")
    farm_id = dl.create_farm(
        displayName=ctx.unique_name("sim2real-limtok-"), tags={"sim2real": CHECK}
    )["farmId"]
    ctx.on_cleanup(
        _teardown(lambda: dl.delete_farm(farmId=farm_id), "ResourceNotFoundException")
    )
    assert isinstance(farm_id, str) and _FARM_ID.fullmatch(farm_id), (
        f"farmId {farm_id!r} is not farm-<32 hex>"
    )

    request = {
        "farmId": farm_id,
        "displayName": "render-seats",
        "amountRequirementName": "amount.seats",
        "maxCount": 6,
        "description": "seat count",
    }
    token = str(uuid.uuid4())
    first = dl.create_limit(clientToken=token, **request)["limitId"]
    ctx.on_cleanup(
        _teardown(
            lambda: dl.delete_limit(farmId=farm_id, limitId=first), "ResourceNotFoundException"
        )
    )
    assert _LIMIT_ID.match(first), f"limitId {first!r} is not limit-<32 hex>"

    again = dl.create_limit(clientToken=token, **request)["limitId"]
    if again != first:
        ctx.on_cleanup(
            _teardown(
                lambda: dl.delete_limit(farmId=farm_id, limitId=again),
                "ResourceNotFoundException",
            )
        )
    assert again == first, "the retried CreateLimit answered a different limit id"

    found = _limits_settle(dl, farm_id, {first}, 60.0)
    assert list(found) == [first], (
        f"after two calls with one token the farm lists {len(found)} limit(s), "
        f"first present: {first in found}"
    )
    got = dl.get_limit(farmId=farm_id, limitId=first)
    seen = (got["displayName"], got["amountRequirementName"], got["maxCount"], got["currentCount"])
    assert seen == ("render-seats", "amount.seats", 6, 0), f"the limit reads back as {seen!r}"

    other = dl.create_limit(clientToken=str(uuid.uuid4()), **request)["limitId"]
    ctx.on_cleanup(
        _teardown(
            lambda: dl.delete_limit(farmId=farm_id, limitId=other), "ResourceNotFoundException"
        )
    )
    assert _LIMIT_ID.match(other) and other != first, (
        f"a new client token answered {'the first limit' if other == first else 'a malformed id'}"
    )
    found = _limits_settle(dl, farm_id, {first, other}, 60.0)
    assert set(found) == {first, other}, (
        f"after a call with a second token the farm lists {len(found)} limit(s), "
        f"first present: {first in found}, second present: {other in found}"
    )
    assert found[other]["amountRequirementName"] == "amount.seats", (
        f"the second limit lists amount {found[other].get('amountRequirementName')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
