"""delete-queue-with-an-active-limit-association-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-queue-with-an-active-limit-association-rejected"
GROUP = "queue-limit-associations"
SERVICES = ["deadline"]

_GONE = ("ResourceNotFoundException",)


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_farm(dl, logs, farm_id: str, budget_s: float = 40.0) -> None:
    """Delete the farm, then the log groups Deadline Cloud made for its queues and fleets."""
    _teardown(lambda: dl.delete_farm(farmId=farm_id), *_GONE)()
    prefix = f"/aws/deadline/{farm_id}/"
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        names = [g["logGroupName"] for p in logs.get_paginator("describe_log_groups").paginate(
            logGroupNamePrefix=prefix) for g in p["logGroups"]]
        clean = 0 if names else clean + 1
        for name in names:
            _teardown(lambda n=name: logs.delete_log_group(logGroupName=n), *_GONE)()
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"{len(names)} log group(s) under the farm prefix still present")
            time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _associations(dl, farm_id: str, **scope) -> dict:
    """queueId -> status of every limit association in the farm under ``scope``, across pages."""
    out: dict = {}
    kwargs = {"farmId": farm_id, **scope}
    while True:
        page = dl.list_queue_limit_associations(**kwargs)
        for a in page["queueLimitAssociations"]:
            out[a["queueId"]] = a["status"]
        token = page.get("nextToken")
        if not token:
            return out
        kwargs["nextToken"] = token


def _until(ctx, read, done, what: str, cap_s: float = 300.0):
    """Poll ``read()`` until ``done`` holds, within the check's remaining time."""
    deadline = time.monotonic() + max(90.0, min(cap_s, ctx.time_left() - 60.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(2)


def _stop_and_drop(ctx, dl, farm_id: str, queue_id: str, limit_id: str) -> None:
    """Stop one association, wait until STOPPED, then delete it; already gone is fine."""
    try:
        dl.update_queue_limit_association(
            farmId=farm_id, queueId=queue_id, limitId=limit_id,
            status="STOP_LIMIT_USAGE_AND_CANCEL_TASKS",
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] in _GONE:
            return
        raise
    _until(ctx, lambda: dl.get_queue_limit_association(
        farmId=farm_id, queueId=queue_id, limitId=limit_id)["status"],
        lambda s: s == "STOPPED", "the association stopping")
    _teardown(lambda: dl.delete_queue_limit_association(
        farmId=farm_id, queueId=queue_id, limitId=limit_id), *_GONE)()


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteQueue is refused while the queue holds a limit association, leaving the queue and its
    ACTIVE association listed; once that association is stopped and deleted the identical delete
    succeeds, and the other queue's association on the limit stays listed throughout.

    Reference: https://docs.aws.amazon.com/deadline-cloud/latest/developerguide/job-limit-associate.html
    """
    dl = ctx.client("deadline")
    logs = ctx.client("logs")
    tag = {"sim2real": CHECK}

    farm_id = dl.create_farm(displayName=ctx.unique_name("sim2real-behav-farm-"), tags=tag)["farmId"]
    ctx.on_cleanup(lambda f=farm_id: _drop_farm(dl, logs, f))
    assert farm_id.startswith("farm-") and len(farm_id) == 37, f"farm id has shape {farm_id!r}"

    queues = []
    for label in ("kept", "dropped"):
        qid = dl.create_queue(
            farmId=farm_id, displayName=ctx.unique_name(f"sim2real-behav-{label}-"), tags=tag
        )["queueId"]
        ctx.on_cleanup(_teardown(lambda q=qid: dl.delete_queue(farmId=farm_id, queueId=q), *_GONE))
        assert qid.startswith("queue-") and len(qid) == 38, f"queue id has shape {qid!r}"
        queues.append(qid)
    kept, dropped = queues

    limit_id = dl.create_limit(
        farmId=farm_id, displayName=ctx.unique_name("sim2real-behav-limit-"),
        amountRequirementName="amount.CompositorSeat", maxCount=2,
    )["limitId"]
    ctx.on_cleanup(_teardown(lambda li=limit_id: dl.delete_limit(farmId=farm_id, limitId=li), *_GONE))
    assert limit_id.startswith("limit-") and len(limit_id) == 38, f"limit id has shape {limit_id!r}"

    for qid in queues:
        dl.create_queue_limit_association(farmId=farm_id, queueId=qid, limitId=limit_id)
        ctx.on_cleanup(lambda q=qid: _stop_and_drop(ctx, dl, farm_id, q, limit_id))

    both = _until(ctx, lambda: _associations(dl, farm_id, limitId=limit_id),
                  lambda v: v == {kept: "ACTIVE", dropped: "ACTIVE"}, "both associations listing")
    assert both == {kept: "ACTIVE", dropped: "ACTIVE"}, f"listing by limit was {both!r}"

    got = _refusal(lambda: dl.delete_queue(farmId=farm_id, queueId=dropped))
    assert got == (
        "ConflictException",
        "Request could not be completed: Queue is associated with one or more Limits.",
    ), f"refusal was {got!r}"

    still = dl.get_queue(farmId=farm_id, queueId=dropped)
    assert still["queueId"] == dropped, f"the refused delete left a queue reading {still['queueId']!r}"
    own = _associations(dl, farm_id, queueId=dropped)
    assert own == {dropped: "ACTIVE"}, f"after the refused delete the queue lists {own!r}"
    on_limit = _associations(dl, farm_id, limitId=limit_id)
    assert on_limit == {kept: "ACTIVE", dropped: "ACTIVE"}, (
        f"after the refused delete the limit lists {on_limit!r}"
    )

    _stop_and_drop(ctx, dl, farm_id, dropped, limit_id)
    left = _until(ctx, lambda: _associations(dl, farm_id, limitId=limit_id),
                  lambda v: dropped not in v, "the dropped association leaving the listing")
    assert left == {kept: "ACTIVE"}, f"after the association was deleted the limit lists {left!r}"

    dl.delete_queue(farmId=farm_id, queueId=dropped)
    gone = _refusal(lambda: dl.get_queue(farmId=farm_id, queueId=dropped))
    assert gone == (
        "ResourceNotFoundException", f"Resource of type queue with id {dropped} does not exist."
    ), f"reading the deleted queue gave {gone!r}"
    remaining = _associations(dl, farm_id, limitId=limit_id)
    assert remaining == {kept: "ACTIVE"}, f"after the queue was deleted the limit lists {remaining!r}"

    _stop_and_drop(ctx, dl, farm_id, kept, limit_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
