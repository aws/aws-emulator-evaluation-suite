"""database-snapshot-of-missing-database-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "database-snapshot-of-missing-database-rejected"
GROUP = "snapshots"
SERVICES = ["lightsail"]

_CLEANUP_RESERVE_S = 600


def _refused(fn) -> tuple[str, str]:
    """The (code, message) pair a refused call raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _masked(message: str, name: str) -> str:
    """The message with the run-specific name replaced by <name>; the name must appear in it."""
    assert name in message, f"message {message!r} does not name {name!r}"
    return message.replace(name, "<name>")


def _deadline(ctx, reserve_s: float) -> float:
    """A monotonic deadline from the check's remaining time less ``reserve_s``, at least 60 s out."""
    left = ctx.time_left()
    span = 1500.0 if left is None else max(60.0, left - reserve_s)
    return time.monotonic() + span


def _wait_for(read, ok, until: float, what: str):
    """Poll ``read()`` with a growing pause until ``ok(value)``; raise once ``until`` passes."""
    pause = 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= until:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.4, 15.0)


def _db_state(ls, name: str):
    """The database's state, or None once Lightsail reports it not found."""
    try:
        return ls.get_relational_database(relationalDatabaseName=name)["relationalDatabase"]["state"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return None
        raise


def _snap_record(ls, name: str):
    """The snapshot record, or None once Lightsail reports it not found."""
    try:
        return ls.get_relational_database_snapshot(
            relationalDatabaseSnapshotName=name)["relationalDatabaseSnapshot"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return None
        raise


def _drop_snapshot(ls, name: str) -> None:
    """Wait out a snapshot still being taken, delete it, and wait until it reads not found."""
    until = time.monotonic() + 600
    _wait_for(lambda: _snap_record(ls, name),
              lambda s: s is None or s["state"] != "creating", until, f"snapshot {name} settled")
    try:
        ls.delete_relational_database_snapshot(relationalDatabaseSnapshotName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    _wait_for(lambda: _snap_record(ls, name), lambda s: s is None, until, f"snapshot {name} gone")


def _drop_database(ls, name: str) -> None:
    """Delete the database with no final snapshot, retrying while it is busy, then wait it out."""
    until = time.monotonic() + 900
    pause = 2.0
    for attempt in range(10):
        try:
            ls.delete_relational_database(relationalDatabaseName=name, skipFinalSnapshot=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "OperationFailureException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)
    _wait_for(lambda: _db_state(ls, name), lambda s: s is None, until, f"database {name} gone")


def _smallest_bundle(ls) -> str:
    """The id of the lowest-priced active database bundle."""
    bundles = [b for b in ls.get_relational_database_bundles()["bundles"] if b.get("isActive")]
    assert bundles, "no active database bundle is offered"
    return min(bundles, key=lambda b: (b["price"], b["bundleId"]))["bundleId"]


def _mysql_blueprint(ls) -> str:
    """The engine-default MySQL blueprint id."""
    ids = sorted(b["blueprintId"] for b in ls.get_relational_database_blueprints()["blueprints"]
                 if b.get("engine") == "mysql" and b.get("isEngineDefault"))
    assert ids, "no engine-default MySQL blueprint is offered"
    return ids[0]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A snapshot of an available database is accepted and reads back from that database, while a
    snapshot naming a database that does not exist is refused with NotFoundException naming it, and
    the refused snapshot name then reads as not found.
    """
    ls = ctx.client("lightsail")
    source = ctx.unique_name("sim2real-lsdb-src-")
    kept = ctx.unique_name("sim2real-lsdb-snap-ok-")
    absent_db = ctx.unique_name("sim2real-lsdb-absent-")
    refused = ctx.unique_name("sim2real-lsdb-snap-no-")
    label = [{"key": "check", "value": CHECK}]

    ls.create_relational_database(
        relationalDatabaseName=source, relationalDatabaseBlueprintId=_mysql_blueprint(ls),
        relationalDatabaseBundleId=_smallest_bundle(ls), masterDatabaseName="sampledb",
        masterUsername="db_user", publiclyAccessible=False, tags=label,
    )
    ctx.on_cleanup(lambda: _drop_database(ls, source))
    _wait_for(lambda: _db_state(ls, source), lambda s: s == "available",
              _deadline(ctx, _CLEANUP_RESERVE_S + 600), f"database {source} available")

    # positive control: the same request naming the database that exists is accepted
    ops = ls.create_relational_database_snapshot(
        relationalDatabaseName=source, relationalDatabaseSnapshotName=kept, tags=label,
    )["operations"]
    ctx.on_cleanup(lambda: _drop_snapshot(ls, kept))
    accepted = {(o["resourceName"], o["resourceType"]) for o in ops}
    assert (kept, "RelationalDatabaseSnapshot") in accepted, f"snapshot create answered {accepted!r}"
    taken = _wait_for(lambda: _snap_record(ls, kept),
                      lambda s: s is not None and s["state"] == "available",
                      _deadline(ctx, _CLEANUP_RESERVE_S), f"snapshot {kept} available")
    pair = (taken["name"], taken["fromRelationalDatabaseName"])
    assert pair == (kept, source), f"snapshot read back as {pair!r}"

    # registered before the request, so a target that wrongly accepts it still has it removed
    ctx.on_cleanup(lambda: _drop_snapshot(ls, refused))
    code, message = _refused(lambda: ls.create_relational_database_snapshot(
        relationalDatabaseName=absent_db, relationalDatabaseSnapshotName=refused, tags=label,
    ))
    got = (code, _masked(message, absent_db))
    assert got == ("NotFoundException", "The RelationalDatabase does not exist: <name>"), (
        f"snapshot of a missing database answered {got!r}"
    )

    code, message = _refused(lambda: ls.get_relational_database_snapshot(
        relationalDatabaseSnapshotName=refused))
    got = (code, _masked(message, refused))
    assert got == ("NotFoundException", "The RelationalDatabaseSnapshot does not exist: <name>"), (
        f"reading the refused snapshot name answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
