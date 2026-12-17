"""list-budgets-pages-of-one-concatenate-to-the-unpaged-list-and-an-unissued-token-rejected."""
from __future__ import annotations

import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-budgets-pages-of-one-concatenate-to-the-unpaged-list-and-an-unissued-token-rejected"
GROUP = "pagination"
SERVICES = ["deadline"]

_BUDGET_ID = re.compile(r"^budget-[0-9a-f]{32}$")


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo`` and raises on anything but a not-found answer."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_log_group(logs, name: str, budget_s: float = 90.0) -> None:
    """Delete a service-made log group until three consecutive reads miss it."""
    stop = time.monotonic() + budget_s
    misses = 0
    while misses < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            misses = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            misses += 1
        if misses < 3:
            if time.monotonic() > stop:
                raise AssertionError(f"log group {name} still reappearing after {budget_s}s")
            time.sleep(2)


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; a success fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {got!r}")



def _paged(dl, farm_id: str, size: int) -> list:
    """Each page of ListBudgets at ``size`` items per page, as lists of budget ids."""
    pages = []
    token = None
    while True:
        page = dl.list_budgets(
            farmId=farm_id, maxResults=size, **({"nextToken": token} if token else {})
        )
        pages.append([b["budgetId"] for b in page["budgets"]])
        token = page.get("nextToken")
        if not token or len(pages) > 20:
            return pages


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """ListBudgets at one budget per page returns pages that join to the unpaged list with no budget
    twice, and a nextToken the service never issued is refused while the issued one is honoured.
    """
    dl = ctx.client("deadline")
    logs = ctx.client("logs")
    marker = {"sim2real": CHECK}

    farm_id = dl.create_farm(displayName=ctx.unique_name("sim2real-farm-"), tags=marker)["farmId"]
    ctx.on_cleanup(_teardown(lambda: dl.delete_farm(farmId=farm_id), "ResourceNotFoundException"))
    assert re.fullmatch(r"farm-[0-9a-f]{32}", farm_id), f"CreateFarm returned farmId {farm_id!r}"
    queue_id = dl.create_queue(
        farmId=farm_id, displayName=ctx.unique_name("sim2real-queue-"), tags=marker
    )["queueId"]
    assert re.fullmatch(r"queue-[0-9a-f]{32}", queue_id), (
        f"CreateQueue returned queueId {queue_id!r}"
    )
    ctx.on_cleanup(lambda: _drop_log_group(logs, f"/aws/deadline/{farm_id}/{queue_id}"))
    ctx.on_cleanup(_teardown(
        lambda: dl.delete_queue(farmId=farm_id, queueId=queue_id), "ResourceNotFoundException"
    ))

    start = datetime.now(timezone.utc)
    made = []
    for n in range(3):
        budget_id = dl.create_budget(
            farmId=farm_id,
            displayName=ctx.unique_name(f"sim2real-budget-{n}-"),
            usageTrackingResource={"queueId": queue_id},
            approximateDollarLimit=5.0 + n,
            actions=[{"type": "STOP_SCHEDULING_AND_CANCEL_TASKS", "thresholdPercentage": 90.0}],
            schedule={"fixed": {"startTime": start, "endTime": start + timedelta(days=30)}},
        )["budgetId"]
        ctx.on_cleanup(_teardown(
            lambda b=budget_id: dl.delete_budget(farmId=farm_id, budgetId=b),
            "ResourceNotFoundException",
        ))
        assert _BUDGET_ID.match(budget_id), f"CreateBudget returned {budget_id!r}"
        made.append(budget_id)

    left = ctx.time_left()
    stop = time.monotonic() + (60.0 if left is None else max(10.0, min(60.0, left - 60.0)))
    while True:
        whole = [b["budgetId"] for b in dl.list_budgets(farmId=farm_id)["budgets"]]
        if sorted(whole) == sorted(made):
            break
        if time.monotonic() > stop:
            raise AssertionError(
                f"the unpaged list holds {len(whole)} budget(s), {len(set(whole) & set(made))} "
                f"of the {len(made)} created in this farm"
            )
        time.sleep(2)

    pages = _paged(dl, farm_id, 1)
    assert all(len(p) <= 1 for p in pages), (
        f"pages of one carried {[len(p) for p in pages]!r} budgets; none may hold more than one"
    )
    joined = [b for p in pages for b in p]
    assert len(set(joined)) == len(joined), f"a budget appeared on two pages: {joined!r}"
    assert sorted(joined) == sorted(whole), (
        f"the pages joined to {len(joined)} budget(s) that differ from the unpaged list"
    )

    pages_of_two = _paged(dl, farm_id, 2)
    assert all(len(p) <= 2 for p in pages_of_two) and len(pages_of_two[0]) == 2, (
        f"pages of two carried {[len(p) for p in pages_of_two]!r}; expected a full first page "
        "and none over two"
    )
    assert sorted(b for p in pages_of_two for b in p) == sorted(made), (
        "pages of two joined to a different set of budgets than were created"
    )

    head = dl.list_budgets(farmId=farm_id, maxResults=1)
    issued = head.get("nextToken")
    assert isinstance(issued, str) and issued, (
        f"a first page of one over three budgets carried nextToken {issued!r}"
    )
    bogus = "sim2real-never-issued-" + issued[-8:]
    got = _refusal(lambda: dl.list_budgets(farmId=farm_id, maxResults=1, nextToken=bogus))
    assert got == ("ValidationException", "The provided next token is not valid."), (
        f"an unissued nextToken answered {got!r}"
    )
    shown = [b["budgetId"] for b in head["budgets"]]
    resumed = [b["budgetId"] for b in
               dl.list_budgets(farmId=farm_id, maxResults=1, nextToken=issued)["budgets"]]
    assert len(shown) == 1 and len(resumed) == 1, (
        f"the first page held {len(shown)} and the resumed page {len(resumed)} budget(s)"
    )
    assert resumed[0] in made and resumed[0] != shown[0], (
        "the issued nextToken did not resume on another budget of this farm"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
