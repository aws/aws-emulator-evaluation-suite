"""get-space-returns-each-setting-create-space-gave."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'get-space-returns-each-setting-create-space-gave'
GROUP = 'configuration'
SERVICES = ['opensearchmemory']

_SPACE_ID = re.compile(r"^sp-[a-f0-9]{12}$")
_KEY_ARN = re.compile(r"^arn:aws[a-z-]*:kms:([a-z0-9-]+):(\d{12}):key/[0-9a-f-]{36}$")
_MODEL = "anthropic.claude-opus-5-5"
_STRATEGIES = [
    {"type": "SEMANTIC", "name": "user-facts", "description": "Facts a user states about themself."},
    {"type": "SUMMARY", "name": "session-recap", "configuration": {"extractEveryNMessages": 6}},
]


def _left(ctx, default: float) -> float:
    left = ctx.time_left()
    return default if left is None else left


def _until_not_transitioning(ctx, osm, space_id: str, budget_s: float = 900.0) -> str:
    """Read GetSpace until the space is past CREATING and UPDATING, returning that status."""
    deadline = time.monotonic() + min(budget_s, max(_left(ctx, budget_s) - 120.0, 30.0))
    while True:
        status = osm.get_space(spaceId=space_id)["status"]
        if status not in ("CREATING", "UPDATING"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"space still {status!r} when the wait ran out")
        time.sleep(2)


def _delete_and_confirm(ctx, osm, space_id: str) -> None:
    """Delete the space once allowed and read until it is gone, before its key is retired."""
    try:
        if _until_not_transitioning(ctx, osm, space_id, budget_s=600.0) != "DELETING":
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


def _retire_key(kms, key_id: str) -> None:
    """Schedule the check's own key for deletion at the shortest window."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetSpace returns every setting CreateSpace was given, member by member: strategies,
    both retention periods, the pinned extraction model and the customer managed key.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/memory-spaces.html
    """
    osm = ctx.client("opensearchmemory")
    kms = ctx.client("kms")
    name = ctx.unique_name("sim2real-osm-cfg-")

    key = kms.create_key(
        Description=f"{name} space key",
        KeySpec="SYMMETRIC_DEFAULT",
        KeyUsage="ENCRYPT_DECRYPT",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_arn = key["Arn"]
    ctx.on_cleanup(lambda kid=key["KeyId"]: _retire_key(kms, kid))
    shape = _KEY_ARN.match(key_arn)
    assert shape and shape.groups() == (ctx.region, ctx.account), (
        f"key ARN {key_arn!r} does not name this Region and account"
    )

    created = osm.create_space(
        name=name,
        memoryStrategies=_STRATEGIES,
        eventExpiryDays=45,
        memoryExpiryDays=400,
        extractionModelId=_MODEL,
        encryptionConfiguration={"kmsKeyArn": key_arn},
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    space_id = created["spaceId"]
    ctx.on_cleanup(lambda sid=space_id: _delete_and_confirm(ctx, osm, sid))
    assert _SPACE_ID.match(space_id), f"spaceId {space_id!r} is not sp- and 12 hex digits"

    settled = _until_not_transitioning(ctx, osm, space_id)
    assert settled == "ACTIVE", f"the new space settled on {settled!r}, expected 'ACTIVE'"
    got = osm.get_space(spaceId=space_id)

    assert got["name"] == name, f"GetSpace name is {got['name']!r}, expected {name!r}"
    assert got.get("eventExpiryDays") == 45, f"eventExpiryDays is {got.get('eventExpiryDays')!r}"
    assert got.get("memoryExpiryDays") == 400, (
        f"memoryExpiryDays is {got.get('memoryExpiryDays')!r}, expected 400"
    )
    assert got.get("extractionModelId") == _MODEL, (
        f"extractionModelId is {got.get('extractionModelId')!r}, expected {_MODEL!r}"
    )
    assert got.get("encryptionConfiguration", {}).get("kmsKeyArn") == key_arn, (
        f"encryptionConfiguration is {got.get('encryptionConfiguration')!r}, expected the new key"
    )

    returned = {s.get("name"): s for s in got.get("memoryStrategies", [])}
    assert sorted(returned) == sorted(s["name"] for s in _STRATEGIES), (
        f"GetSpace lists strategies {sorted(map(str, returned))!r}"
    )
    for sent in _STRATEGIES:
        back = returned[sent["name"]]
        assert back["type"] == sent["type"], f"strategy {sent['name']!r} came back {back!r}"
        if "description" in sent:
            assert back.get("description") == sent["description"], (
                f"strategy {sent['name']!r} description came back {back.get('description')!r}"
            )
        for member, value in sent.get("configuration", {}).items():
            assert back.get("configuration", {}).get(member) == value, (
                f"strategy {sent['name']!r} {member} came back {back.get('configuration')!r}"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
