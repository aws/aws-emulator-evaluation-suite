"""postgres-log-events-from-head-rejected."""
from __future__ import annotations

import time
from datetime import datetime

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "postgres-log-events-from-head-rejected"
GROUP = "managed-database-logs"
SERVICES = ["lightsail"]

READY_WAIT_S = 1500.0
REMOVAL_WAIT_S = 600.0


def _rejected(call):
    """The ``(code, message)`` a refused call carries; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, got a successful answer {answer!r}")


def _check_events_answer(answer: dict, label: str) -> None:
    """The read returns an event list whose entries carry createdAt and message, and both tokens."""
    events = answer.get("resourceLogEvents")
    assert isinstance(events, list), f"{label}: response keys were {sorted(answer)!r}"
    missing = [t for t in ("nextBackwardToken", "nextForwardToken")
               if not isinstance(answer.get(t), str)]
    assert not missing, f"{label}: no string {missing!r} among keys {sorted(answer)!r}"
    for event in events:
        assert isinstance(event.get("createdAt"), datetime), f"{label}: event fields {sorted(event)!r}"
        assert isinstance(event.get("message"), str), f"{label}: event fields {sorted(event)!r}"


def _within_budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _postgres_default(ls) -> str:
    offered = ls.get_relational_database_blueprints()["blueprints"]
    ids = [b["blueprintId"] for b in offered
           if b.get("engine") == "postgres" and b.get("isEngineDefault")]
    assert ids, f"no default PostgreSQL blueprint offered: {[b.get('blueprintId') for b in offered]!r}"
    return ids[0]


def _cheapest_single_node(ls) -> str:
    offered = ls.get_relational_database_bundles()["bundles"]
    usable = [b for b in offered if b.get("isActive") and "_ha_" not in b.get("bundleId", "")]
    assert usable, f"no active single-node bundle offered: {[b.get('bundleId') for b in offered]!r}"
    return min(usable, key=lambda b: b["price"])["bundleId"]


def _until_available(ls, name: str, wait_s: float) -> dict:
    stop_at = time.monotonic() + wait_s
    delay = 2.0
    while True:
        state = ls.get_relational_database(relationalDatabaseName=name)["relationalDatabase"]
        if state["state"] == "available":
            return state
        if time.monotonic() > stop_at:
            raise AssertionError(f"{name} remained {state['state']!r} for {wait_s:.0f}s")
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _remove(ls, name: str, wait_s: float) -> None:
    try:
        ls.delete_relational_database(relationalDatabaseName=name, skipFinalSnapshot=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    stop_at = time.monotonic() + wait_s
    delay = 2.0
    while True:
        try:
            ls.get_relational_database(relationalDatabaseName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if time.monotonic() > stop_at:
            raise AssertionError(f"{name} was still readable {wait_s:.0f}s after its delete")
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A PostgreSQL managed database refuses any startFromHead value on a log read, true or
    false, while the same read of its single postgresql stream without the flag succeeds.

    Reference: https://docs.aws.amazon.com/lightsail/2016-11-28/api-reference/API_GetRelationalDatabaseLogEvents.html
    """
    ls = ctx.client("lightsail")
    name = ctx.unique_name("sim2real-behav-lspg-")

    ls.create_relational_database(
        relationalDatabaseName=name,
        relationalDatabaseBlueprintId=_postgres_default(ls),
        relationalDatabaseBundleId=_cheapest_single_node(ls),
        masterDatabaseName="probe",
        masterUsername="probeowner",
        publiclyAccessible=False,
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove(ls, name, _within_budget(ctx, REMOVAL_WAIT_S)))
    db = _until_available(ls, name, _within_budget(ctx, READY_WAIT_S))
    assert db["engine"] == "postgres", f"database engine is {db['engine']!r}"

    streams = ls.get_relational_database_log_streams(relationalDatabaseName=name)["logStreams"]
    assert streams == ["postgresql"], f"a PostgreSQL database listed log streams {streams!r}"

    tail = ls.get_relational_database_log_events(
        relationalDatabaseName=name, logStreamName="postgresql"
    )
    _check_events_answer(tail, "tail read before the refusals")

    refusal = ("InvalidInputException",
               "Sorry, the input startFromHead is not a valid option for Postgres.")
    for from_head in (True, False):
        got = _rejected(lambda flag=from_head: ls.get_relational_database_log_events(
            relationalDatabaseName=name, logStreamName="postgresql", startFromHead=flag))
        assert got == refusal, f"a read passing startFromHead={from_head} gave {got!r}"

    again = ls.get_relational_database_log_events(
        relationalDatabaseName=name, logStreamName="postgresql"
    )
    _check_events_answer(again, "tail read after the refusals")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
