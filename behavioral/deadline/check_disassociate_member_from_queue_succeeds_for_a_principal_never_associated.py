"""disassociate-member-from-queue-succeeds-for-a-principal-never-associated."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disassociate-member-from-queue-succeeds-for-a-principal-never-associated"
GROUP = "membership"
SERVICES = ["deadline"]

# A well-formed IAM Identity Center user id that was never made a member of anything.
_USER = "00000000-0000-4000-8000-0000000000d4"
_NO_QUEUE = "queue-" + "0" * 32
_LABEL = {"sim2real": "disassociate-member-from-queue"}


def _undo(fn, *gone: str):
    def runner() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return runner


def _service_log_sweep(ctx, farm_id: str):
    """Deletes the log groups the service opens under the farm, until three reads in a row find none."""
    logs = ctx.client("logs")
    prefix = f"/aws/deadline/{farm_id}/"

    def sweep() -> None:
        quiet = 0
        for _ in range(20):
            pages = logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=prefix)
            names = [g["logGroupName"] for page in pages for g in page["logGroups"]]
            for group in names:
                _undo(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException")()
            quiet = 0 if names else quiet + 1
            if quiet == 3:
                return
            time.sleep(2)
        raise AssertionError(f"log groups under the farm prefix kept reappearing: {len(names)} still listed")

    return sweep


def _body(response: dict) -> dict:
    return {k: v for k, v in response.items() if k != "ResponseMetadata"}


def _member_ids(dl, farm_id: str, queue_id: str) -> list[str]:
    ids: list[str] = []
    for page in dl.get_paginator("list_queue_members").paginate(farmId=farm_id, queueId=queue_id):
        ids.extend(m["principalId"] for m in page["members"])
    return ids


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Removing a user that was never a queue member succeeds with an empty answer, also for a queue
    id the farm never had, and leaves the queue and its member list as they were.
    """
    dl = ctx.client("deadline")
    farm_id = dl.create_farm(displayName=ctx.unique_name("sim2real-farm-"), tags=_LABEL)["farmId"]
    ctx.on_cleanup(_undo(lambda f=farm_id: dl.delete_farm(farmId=f), "ResourceNotFoundException"))
    # The service opens a log group per queue and fleet; it outlives them, so it is swept after both.
    ctx.on_cleanup(_service_log_sweep(ctx, farm_id))
    assert re.fullmatch(r"farm-[0-9a-f]{32}", farm_id), f"CreateFarm returned a malformed id: {farm_id!r}"

    name = ctx.unique_name("sim2real-queue-")
    queue_id = dl.create_queue(farmId=farm_id, displayName=name, tags=_LABEL)["queueId"]
    ctx.on_cleanup(_undo(
        lambda f=farm_id, q=queue_id: dl.delete_queue(farmId=f, queueId=q), "ResourceNotFoundException"
    ))
    assert re.fullmatch(r"queue-[0-9a-f]{32}", queue_id), f"CreateQueue returned a malformed id: {queue_id!r}"
    assert _member_ids(dl, farm_id, queue_id) == [], "a new queue already lists members"

    answer = dl.disassociate_member_from_queue(farmId=farm_id, queueId=queue_id, principalId=_USER)
    assert answer["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"removing a non-member answered HTTP {answer['ResponseMetadata']['HTTPStatusCode']!r}"
    )
    assert _body(answer) == {}, f"removing a non-member returned a body: {_body(answer)!r}"

    queue = dl.get_queue(farmId=farm_id, queueId=queue_id)
    assert queue["displayName"] == name, f"GetQueue displayName is {queue['displayName']!r}, expected {name!r}"
    assert _member_ids(dl, farm_id, queue_id) == [], "the queue lists members after removing a non-member"

    # A queue id the farm never had is answered the same way rather than as not found.
    other = dl.disassociate_member_from_queue(farmId=farm_id, queueId=_NO_QUEUE, principalId=_USER)
    assert other["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"removing from a queue that does not exist answered HTTP {other['ResponseMetadata']['HTTPStatusCode']!r}"
    )
    assert _body(other) == {}, f"removing from a queue that does not exist returned {_body(other)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
