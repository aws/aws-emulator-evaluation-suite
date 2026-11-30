"""database-log-streams-listed-then-refused-after-delete."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "database-log-streams-listed-then-refused-after-delete"
GROUP = "observability"
SERVICES = ["lightsail"]

_AVAILABLE_BUDGET_S = 1500
_GONE_BUDGET_S = 600
_MYSQL_STREAMS = {"error", "general", "slowquery"}


def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call answered {result!r}")


def _state(ls, name: str) -> str | None:
    """The database's state, or None once Lightsail no longer knows it."""
    try:
        return ls.get_relational_database(relationalDatabaseName=name)["relationalDatabase"]["state"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return None
        raise


def _wait(ls, name: str, done, budget_s: float, what: str) -> None:
    """Poll the database's state until ``done(state)``, backing off from 2 s to 30 s."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        state = _state(ls, name)
        if done(state):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"database {name} not {what} after {budget_s:.0f}s: {state!r}")
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _teardown_database(ls, name: str, budget_s: float):
    def run_undo() -> None:
        try:
            ls.delete_relational_database(relationalDatabaseName=name, skipFinalSnapshot=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
        _wait(ls, name, lambda s: s is None, budget_s, "deleted")

    return run_undo


def _smallest_mysql(ls) -> tuple[str, str]:
    """The engine-default MySQL blueprint and the cheapest active bundle."""
    blueprints = ls.get_relational_database_blueprints()["blueprints"]
    mysql = [b["blueprintId"] for b in blueprints if b["engine"] == "mysql" and b["isEngineDefault"]]
    assert mysql, f"no engine-default mysql blueprint among {[b['blueprintId'] for b in blueprints]!r}"
    bundles = [b for b in ls.get_relational_database_bundles()["bundles"] if b["isActive"]]
    assert bundles, "no active relational database bundle is offered"
    return mysql[0], min(bundles, key=lambda b: b["price"])["bundleId"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A MySQL database lists its error, general and slow-query log streams, each readable,
    while an unlisted stream is refused; after deletion the listing is refused with
    NotFoundException.
    """
    ls = ctx.client("lightsail")
    name = ctx.unique_name("sim2real-lsdb-")
    blueprint, bundle = _smallest_mysql(ls)

    ls.create_relational_database(
        relationalDatabaseName=name, relationalDatabaseBlueprintId=blueprint,
        relationalDatabaseBundleId=bundle, masterDatabaseName="probe", masterUsername="probeadmin",
        publiclyAccessible=False, tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(_teardown_database(ls, name, _GONE_BUDGET_S))
    _wait(ls, name, lambda s: s == "available",
          min(_AVAILABLE_BUDGET_S, _wait_budget(ctx, _GONE_BUDGET_S)), "available")

    streams = ls.get_relational_database_log_streams(relationalDatabaseName=name)["logStreams"]
    assert set(streams) == _MYSQL_STREAMS and len(streams) == len(_MYSQL_STREAMS), (
        f"log streams were {streams!r}, expected {sorted(_MYSQL_STREAMS)!r}"
    )
    for stream in streams:
        events = ls.get_relational_database_log_events(
            relationalDatabaseName=name, logStreamName=stream, startFromHead=True
        )
        assert isinstance(events.get("resourceLogEvents"), list), (
            f"stream {stream!r}: resourceLogEvents was {events.get('resourceLogEvents')!r}"
        )

    got = _refusal(lambda: ls.get_relational_database_log_events(
        relationalDatabaseName=name, logStreamName="postgresql", startFromHead=True
    ))
    assert got == ("InvalidInputException", "Sorry, the input log stream name is not valid."), (
        f"unlisted stream answered {got!r}"
    )

    ls.delete_relational_database(relationalDatabaseName=name, skipFinalSnapshot=True)
    _wait(ls, name, lambda s: s is None, _GONE_BUDGET_S, "deleted")

    got = _refusal(lambda: ls.get_relational_database_log_streams(relationalDatabaseName=name))
    assert got == ("NotFoundException", f"The RelationalDatabase does not exist: {name}"), (
        f"log streams of the deleted database answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
