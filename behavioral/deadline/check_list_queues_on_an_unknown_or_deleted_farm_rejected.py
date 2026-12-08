"""list-queues-on-an-unknown-or-deleted-farm-rejected."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'list-queues-on-an-unknown-or-deleted-farm-rejected'
GROUP = 'listing'
SERVICES = ['deadline']

# The not-found template around the farm id it names.
_FARM_MISSING_HEAD = "Resource of type farm with id "
_MISSING_TAIL = " does not exist."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_groups(logs, prefix: str, *, reads: int = 3, budget_s: float = 60.0) -> None:
    """Delete every log group under ``prefix`` until ``reads`` consecutive reads find none.

    Deadline keeps a queue's log group after the queue is deleted, so the farm's are reaped here.
    """
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < reads:
        names = [
            g["logGroupName"]
            for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=prefix)
            for g in page["logGroups"]
        ]
        clean = 0 if names else clean + 1
        for name in names:
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        if clean < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log groups under {prefix} still present after {budget_s}s")
            time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _poll_refusal(ctx, fn) -> tuple[str, str | None]:
    """Call ``fn`` until it is refused; the last (code, message), or ("", None) if it never was."""
    deadline = time.monotonic() + max(20.0, min(90.0, ctx.time_left() - 60.0))
    while True:
        try:
            fn()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        if time.monotonic() > deadline:
            return "", None
        time.sleep(2)


def _queue_ids(dl, farm_id: str) -> set[str]:
    ids: set[str] = set()
    for page in dl.get_paginator("list_queues").paginate(farmId=farm_id):
        ids.update(q["queueId"] for q in page["queues"])
    return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListQueues names a farm that exists: a well-formed farm id never created, and the check's
    own farm once deleted, are refused as a missing farm while the live farm lists its queue.
    """
    dl = ctx.client("deadline")
    label = {"sim2real": CHECK}

    farm_id = dl.create_farm(displayName=ctx.unique_name("sim2real-behav-farm-"), tags=label)["farmId"]
    ctx.on_cleanup(_teardown(lambda: dl.delete_farm(farmId=farm_id), "ResourceNotFoundException"))
    ctx.on_cleanup(lambda: _reap_log_groups(ctx.client("logs"), f"/aws/deadline/{farm_id}/"))
    assert farm_id.startswith("farm-") and len(farm_id) == 37, f"farmId has the wrong shape: {farm_id!r}"
    queue_id = dl.create_queue(
        farmId=farm_id, displayName=ctx.unique_name("sim2real-behav-queue-"), tags=label
    )["queueId"]
    ctx.on_cleanup(_teardown(
        lambda: dl.delete_queue(farmId=farm_id, queueId=queue_id), "ResourceNotFoundException"
    ))
    assert queue_id.startswith("queue-"), f"queueId has the wrong shape: {queue_id!r}"

    listed = _queue_ids(dl, farm_id)
    assert listed == {queue_id}, f"the live farm listed {sorted(listed)!r}, expected its one queue"

    unknown = "farm-" + secrets.token_hex(16)
    code, message = _refusal(lambda: dl.list_queues(farmId=unknown))
    assert code == "ResourceNotFoundException", (
        f"listing queues of a farm never created gave {code!r}, expected ResourceNotFoundException"
    )
    assert message.startswith(_FARM_MISSING_HEAD) and message.endswith(_MISSING_TAIL), (
        f"listing queues of a farm never created was refused with {message!r}"
    )
    assert unknown in message, f"the refusal for the farm never created did not name it: {message!r}"
    code, message = _refusal(lambda: dl.get_farm(farmId=unknown))
    assert code == "ResourceNotFoundException", f"the never-created farm read back as {code!r}"
    assert message.startswith(_FARM_MISSING_HEAD) and message.endswith(_MISSING_TAIL), (
        f"reading the farm never created was refused with {message!r}"
    )

    dl.delete_queue(farmId=farm_id, queueId=queue_id)
    dl.delete_farm(farmId=farm_id)
    code, message = _poll_refusal(ctx, lambda: dl.list_queues(farmId=farm_id))
    assert code == "ResourceNotFoundException", (
        f"listing queues of the deleted farm still gave {code!r}, expected ResourceNotFoundException"
    )
    assert message.startswith(_FARM_MISSING_HEAD) and message.endswith(_MISSING_TAIL), (
        f"listing queues of the deleted farm was refused with {message!r}"
    )
    assert farm_id in message, f"the refusal for the deleted farm did not name it: {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
