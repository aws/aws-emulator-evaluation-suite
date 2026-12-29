"""update-collection-group-replayed-client-token-has-no-second-effect."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-collection-group-replayed-client-token-has-no-second-effect"
GROUP = "idempotency"
SERVICES = ["opensearchserverless"]

_FIRST_LIMITS = {"maxIndexingCapacityInOCU": 8.0, "maxSearchCapacityInOCU": 8.0}
_SECOND_LIMITS = {"maxIndexingCapacityInOCU": 16.0, "maxSearchCapacityInOCU": 4.0}
_GROUP_ID = re.compile(r"[a-z0-9]{3,40}")


def _group_name(ctx) -> str:
    """A lowercase name of 3-32 characters that starts with a letter."""
    raw = re.sub(r"[^a-z0-9-]+", "-", ctx.unique_name("sim2real-cgtok").lower())
    return re.sub(r"-{2,}", "-", raw)[:32].rstrip("-")


def _read(aoss, group_id: str) -> dict:
    found = aoss.batch_get_collection_group(ids=[group_id])["collectionGroupDetails"]
    assert len(found) == 1, f"BatchGetCollectionGroup returned {len(found)} details for one id"
    return found[0]


def _limits(detail: dict) -> dict:
    """The maximum capacities the group reads back; the minimums keep their defaults."""
    held = detail["capacityLimits"]
    return {k: float(held[k]) for k in ("maxIndexingCapacityInOCU", "maxSearchCapacityInOCU")}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An UpdateCollectionGroup replayed with its clientToken returns the first answer; replayed after
    another update it re-applies nothing and answers the group's current settings.
    """
    aoss = ctx.client("opensearchserverless")
    created = aoss.create_collection_group(
        name=_group_name(ctx),
        standbyReplicas="DISABLED",
        description="sim2real initial",
        capacityLimits={"maxIndexingCapacityInOCU": 4, "maxSearchCapacityInOCU": 4},
        tags=[{"key": "sim2real", "value": CHECK}],
    )["createCollectionGroupDetail"]
    group_id = created["id"]
    ctx.on_cleanup(lambda gid=group_id: _delete_group(aoss, gid))
    assert _GROUP_ID.fullmatch(group_id), (
        f"the group id is {len(group_id)} characters and does not match [a-z0-9]{{3,40}}"
    )

    first_token = str(uuid.uuid4())
    first_request = {"id": group_id, "description": "sim2real first",
                     "capacityLimits": _FIRST_LIMITS, "clientToken": first_token}
    first = aoss.update_collection_group(**first_request)["updateCollectionGroupDetail"]
    replay = aoss.update_collection_group(**first_request)["updateCollectionGroupDetail"]
    assert replay == first, f"the replayed update answered {replay!r}, the first {first!r}"

    after_first = _read(aoss, group_id)
    assert (after_first["description"], _limits(after_first)) == ("sim2real first", _FIRST_LIMITS), (
        f"after the first update the group reads {after_first['description']!r} "
        f"{_limits(after_first)!r}"
    )

    second = aoss.update_collection_group(
        id=group_id, description="sim2real second", capacityLimits=_SECOND_LIMITS,
        clientToken=str(uuid.uuid4()),
    )["updateCollectionGroupDetail"]
    assert second["description"] == "sim2real second", (
        f"the second update answered description {second['description']!r}"
    )

    late = aoss.update_collection_group(**first_request)["updateCollectionGroupDetail"]
    # The late replay answers the group as it now stands, not the first update's settings.
    assert late == second, (
        f"replaying the first token after another update answered {late!r}, "
        f"the second update {second!r}"
    )
    final = _read(aoss, group_id)
    assert (final["description"], _limits(final)) == ("sim2real second", _SECOND_LIMITS), (
        f"the late replay changed the group: it reads {final['description']!r} {_limits(final)!r}, "
        f"expected the second update's settings"
    )


def _delete_group(aoss, group_id: str) -> None:
    try:
        aoss.delete_collection_group(id=group_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
