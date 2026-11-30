"""database-log-events-unknown-stream-rejected."""
from __future__ import annotations

import time
from datetime import datetime

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "database-log-events-unknown-stream-rejected"
GROUP = "managed-database-logs"
SERVICES = ["lightsail"]

AVAILABLE_WAIT_S = 1500.0
GONE_WAIT_S = 600.0


def _refusal(call):
    """``(code, message)`` of the refused call; a call that succeeds raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _assert_log_page(page: dict, what: str) -> None:
    """A log read answers a list of events, each with a timestamp and text, plus page tokens."""
    rows = page.get("resourceLogEvents")
    assert isinstance(rows, list), f"{what} answered keys {sorted(page)!r}"
    for token in ("nextBackwardToken", "nextForwardToken"):
        assert isinstance(page.get(token), str), (
            f"{what} carried {token} of type {type(page.get(token)).__name__}; keys {sorted(page)!r}"
        )
    for row in rows:
        assert isinstance(row.get("createdAt"), datetime) and isinstance(row.get("message"), str), (
            f"{what} returned an event with fields {sorted(row)!r}"
        )


def _budget_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _mysql_blueprint(ls) -> str:
    rows = ls.get_relational_database_blueprints()["blueprints"]
    picks = [r["blueprintId"] for r in rows
             if r.get("engine") == "mysql" and r.get("isEngineDefault")]
    assert picks, f"no default MySQL blueprint among {[r.get('blueprintId') for r in rows]!r}"
    return picks[0]


def _smallest_bundle(ls) -> str:
    rows = ls.get_relational_database_bundles()["bundles"]
    single = [r for r in rows if r.get("isActive") and not r.get("bundleId", "").count("_ha_")]
    assert single, f"no active single-node bundle among {[r.get('bundleId') for r in rows]!r}"
    return min(single, key=lambda r: r["price"])["bundleId"]


def _wait_available(ls, name: str, wait_s: float) -> dict:
    deadline = time.monotonic() + wait_s
    pause = 2.0
    while True:
        db = ls.get_relational_database(relationalDatabaseName=name)["relationalDatabase"]
        if db["state"] == "available":
            return db
        if time.monotonic() > deadline:
            raise AssertionError(f"database {name} still {db['state']!r} after {wait_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _delete_and_wait_gone(ls, name: str, wait_s: float) -> None:
    try:
        ls.delete_relational_database(relationalDatabaseName=name, skipFinalSnapshot=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    deadline = time.monotonic() + wait_s
    pause = 2.0
    while True:
        try:
            ls.get_relational_database(relationalDatabaseName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"database {name} still present {wait_s:.0f}s after its delete")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A MySQL managed database lists its log streams and serves events from one of them,
    while a stream name it does not have is refused and a missing database is not found.

    Reference: https://docs.aws.amazon.com/lightsail/2016-11-28/api-reference/API_GetRelationalDatabaseLogEvents.html
    """
    ls = ctx.client("lightsail")
    name = ctx.unique_name("sim2real-behav-lsdb-")
    absent = ctx.unique_name("sim2real-behav-lsdb-absent-")

    ls.create_relational_database(
        relationalDatabaseName=name,
        relationalDatabaseBlueprintId=_mysql_blueprint(ls),
        relationalDatabaseBundleId=_smallest_bundle(ls),
        masterDatabaseName="probe",
        masterUsername="probeadmin",
        publiclyAccessible=False,
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_and_wait_gone(ls, name, _budget_s(ctx, GONE_WAIT_S)))
    db = _wait_available(ls, name, _budget_s(ctx, AVAILABLE_WAIT_S))
    assert db["engine"] == "mysql", f"database engine is {db['engine']!r}"

    streams = ls.get_relational_database_log_streams(relationalDatabaseName=name)["logStreams"]
    assert {"error", "general", "slowquery"} <= set(streams), (
        f"a MySQL database listed log streams {streams!r}"
    )

    events = ls.get_relational_database_log_events(
        relationalDatabaseName=name, logStreamName="error", startFromHead=True
    )
    _assert_log_page(events, "reading the error stream from its head")

    bogus = "sim2real-no-such-stream"
    assert bogus not in streams, f"listed streams unexpectedly include {bogus!r}"
    got = _refusal(lambda: ls.get_relational_database_log_events(
        relationalDatabaseName=name, logStreamName=bogus))
    assert got == ("InvalidInputException", "Sorry, the input log stream name is not valid."), f"unknown stream refused as {got!r}"

    got = _refusal(lambda: ls.get_relational_database_log_streams(relationalDatabaseName=absent))
    code, message = got
    assert code == "NotFoundException" and absent in message, (
        f"missing database refused with code {code!r}, message naming it: {absent in message}"
    )
    assert message.replace(absent, "<name>") == "The RelationalDatabase does not exist: <name>", (
        f"missing database refused with message {message.replace(absent, '<name>')!r}"
    )

    again = ls.get_relational_database_log_streams(relationalDatabaseName=name)["logStreams"]
    assert set(again) == set(streams), f"log streams changed from {streams!r} to {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
