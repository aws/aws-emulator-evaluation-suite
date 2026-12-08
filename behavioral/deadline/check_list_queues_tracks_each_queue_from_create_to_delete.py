"""list-queues-tracks-each-queue-from-create-to-delete."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'list-queues-tracks-each-queue-from-create-to-delete'
GROUP = 'listing'
SERVICES = ['deadline']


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


def _pages(dl, farm_id: str, **filters) -> list[list[dict]]:
    """Every page of ListQueues at one queue per page, following nextToken to the end."""
    pages: list[list[dict]] = []
    token = None
    for _ in range(20):
        kwargs = {"farmId": farm_id, "maxResults": 1, **filters}
        if token:
            kwargs["nextToken"] = token
        resp = dl.list_queues(**kwargs)
        pages.append(resp["queues"])
        token = resp.get("nextToken")
        if not token:
            return pages
    raise AssertionError(f"ListQueues was still paging after {len(pages)} pages of one queue")


def _listed(dl, farm_id: str, **filters) -> dict[str, dict]:
    pages = _pages(dl, farm_id, **filters)
    oversized = [len(p) for p in pages if len(p) > 1]
    assert not oversized, f"maxResults=1 returned pages of {oversized!r} queues"
    ids = [q["queueId"] for p in pages for q in p]
    assert len(ids) == len(set(ids)), f"a queue appeared on more than one page: {ids!r}"
    return {q["queueId"]: q for p in pages for q in p}


def _poll_listing(ctx, dl, farm_id: str, want: set[str]) -> dict[str, dict]:
    """Page ListQueues until its ids are exactly ``want``; the last listing on time-out."""
    deadline = time.monotonic() + max(20.0, min(90.0, ctx.time_left() - 60.0))
    while True:
        listed = _listed(dl, farm_id)
        if set(listed) == want or time.monotonic() > deadline:
            return listed
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListQueues returns each queue of the farm once, with the name, budget action and creator it
    was created with, honours its status filter across pages, and drops a deleted queue.
    """
    dl = ctx.client("deadline")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    label = {"sim2real": CHECK}

    farm_id = dl.create_farm(displayName=ctx.unique_name("sim2real-behav-farm-"), tags=label)["farmId"]
    ctx.on_cleanup(_teardown(lambda: dl.delete_farm(farmId=farm_id), "ResourceNotFoundException"))
    ctx.on_cleanup(lambda: _reap_log_groups(ctx.client("logs"), f"/aws/deadline/{farm_id}/"))
    assert farm_id.startswith("farm-") and len(farm_id) == 37, f"farmId has the wrong shape: {farm_id!r}"

    wanted = {}
    for action in ("NONE", "STOP_SCHEDULING_AND_COMPLETE_TASKS", "NONE"):
        name = ctx.unique_name("sim2real-behav-queue-")
        qid = dl.create_queue(
            farmId=farm_id, displayName=name, defaultBudgetAction=action, tags=label
        )["queueId"]
        ctx.on_cleanup(_teardown(
            lambda q=qid: dl.delete_queue(farmId=farm_id, queueId=q), "ResourceNotFoundException"
        ))
        assert qid.startswith("queue-") and len(qid) == 38, f"queueId has the wrong shape: {qid!r}"
        wanted[qid] = (name, action)

    listed = _poll_listing(ctx, dl, farm_id, set(wanted))
    assert set(listed) == set(wanted), (
        f"ListQueues listed {sorted(listed)!r}, expected exactly the {len(wanted)} created queues"
    )
    for qid, (name, action) in wanted.items():
        got = listed[qid]
        seen = (got["farmId"], got["displayName"], got["defaultBudgetAction"], got["createdBy"])
        assert seen == (farm_id, name, action, caller), (
            f"summary of {qid} was {seen!r}, expected the farm, {name!r}, {action!r} and the caller"
        )
        detail = dl.get_queue(farmId=farm_id, queueId=qid)
        assert got["status"] == detail["status"] == "IDLE", (
            f"queue {qid} listed as {got['status']!r} and read as {detail['status']!r}, expected IDLE"
        )

    idle = _listed(dl, farm_id, status="IDLE")
    assert set(idle) == set(wanted), f"status=IDLE listed {sorted(idle)!r}, expected every queue"
    scheduling = _listed(dl, farm_id, status="SCHEDULING")
    assert scheduling == {}, f"status=SCHEDULING listed idle queues: {sorted(scheduling)!r}"

    gone = next(iter(wanted))
    dl.delete_queue(farmId=farm_id, queueId=gone)
    remaining = set(wanted) - {gone}
    after = _poll_listing(ctx, dl, farm_id, remaining)
    assert set(after) == remaining, (
        f"after deleting one queue ListQueues listed {sorted(after)!r}, expected {sorted(remaining)!r}"
    )
    code, message = _poll_refusal(ctx, lambda: dl.get_queue(farmId=farm_id, queueId=gone))
    assert code == "ResourceNotFoundException", (
        f"reading the deleted queue still gave {code!r}, expected ResourceNotFoundException"
    )
    assert message.startswith("Resource of type queue with id ") and message.endswith(
        " does not exist."
    ), f"reading the deleted queue was refused with {message!r}"
    assert gone in message, f"the refusal for the deleted queue did not name it: {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
