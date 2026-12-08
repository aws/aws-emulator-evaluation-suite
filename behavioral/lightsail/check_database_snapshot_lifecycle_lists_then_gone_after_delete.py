"""database-snapshot-lifecycle-lists-then-gone-after-delete."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "database-snapshot-lifecycle-lists-then-gone-after-delete"
GROUP = "snapshots"
SERVICES = ["lightsail"]

_READY_BUDGET_S = 1200
_SNAPSHOT_BUDGET_S = 600
_GONE_BUDGET_S = 600


def _refused(fn) -> tuple[str, str]:
    """The (code, message) pair a refused call raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _template(message: str, name: str) -> str:
    """The message with the run-specific name masked, so its wording is graded on its own."""
    assert name in message, f"message {message!r} does not name {name!r}"
    return message.replace(name, "<name>")


def _within(ctx, want_s: float, keep_s: float) -> float:
    """``want_s`` capped by the time the check has left after keeping ``keep_s`` back (floor 60 s)."""
    left = ctx.time_left()
    if left is None:
        return want_s
    return max(60.0, min(want_s, left - keep_s))


def _poll(read, done, budget_s: float, what: str):
    """Call ``read()`` until ``done(value)``; back off from 2 s up to 20 s; raise at the deadline."""
    give_up = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= give_up:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _database(ls, name: str):
    """The database record, or None when Lightsail reports it not found."""
    try:
        return ls.get_relational_database(relationalDatabaseName=name)["relationalDatabase"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return None
        raise


def _snapshot(ls, name: str):
    """The snapshot record, or None when Lightsail reports it not found."""
    try:
        return ls.get_relational_database_snapshot(
            relationalDatabaseSnapshotName=name)["relationalDatabaseSnapshot"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return None
        raise


def _listing(ls) -> dict[str, dict]:
    """Every database snapshot of the Region by name, following page tokens."""
    found: dict[str, dict] = {}
    token = None
    for _ in range(50):
        page = ls.get_relational_database_snapshots(**({"pageToken": token} if token else {}))
        for item in page["relationalDatabaseSnapshots"]:
            found[item["name"]] = item
        token = page.get("nextPageToken")
        if not token:
            return found
    raise AssertionError("database snapshot listing did not end within 50 pages")


def _remove_database(ls, name: str) -> None:
    """Delete the database without a final snapshot; a busy database is retried with backoff."""
    pause = 2.0
    for attempt in range(8):
        try:
            ls.delete_relational_database(relationalDatabaseName=name, skipFinalSnapshot=True)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "OperationFailureException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 40.0)


def _remove_snapshot(ls, name: str) -> None:
    try:
        ls.delete_relational_database_snapshot(relationalDatabaseSnapshotName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _engine_default_mysql(ls) -> str:
    offered = ls.get_relational_database_blueprints()["blueprints"]
    picks = sorted(b["blueprintId"] for b in offered
                   if b["engine"] == "mysql" and b["isEngineDefault"])
    assert picks, f"no engine-default MySQL blueprint offered: {[b['blueprintId'] for b in offered]!r}"
    return picks[0]


def _cheapest_bundle(ls) -> str:
    active = [b for b in ls.get_relational_database_bundles()["bundles"] if b["isActive"]]
    assert active, "Lightsail offers no active database bundle"
    return sorted(active, key=lambda b: (b["price"], b["bundleId"]))[0]["bundleId"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A manual snapshot of an available database reports its source database, engine, bundle,
    blueprint and tags, is listed, and once deleted is not found, unlisted and not deletable again.
    """
    ls = ctx.client("lightsail")
    db = ctx.unique_name("sim2real-lsdb-")
    snap = ctx.unique_name("sim2real-lsdbsnap-")
    label = {"key": "sim2real", "value": CHECK}
    blueprint = _engine_default_mysql(ls)
    bundle = _cheapest_bundle(ls)

    ls.create_relational_database(
        relationalDatabaseName=db, relationalDatabaseBlueprintId=blueprint,
        relationalDatabaseBundleId=bundle, masterDatabaseName="appdb", masterUsername="dbadmin",
        publiclyAccessible=False, tags=[label],
    )
    ctx.on_cleanup(lambda name=db: _remove_database(ls, name))
    source = _poll(lambda: _database(ls, db), lambda d: d is not None and d["state"] == "available",
                   _within(ctx, _READY_BUDGET_S, _SNAPSHOT_BUDGET_S + _GONE_BUDGET_S),
                   f"database {db} available")

    started = ls.create_relational_database_snapshot(
        relationalDatabaseName=db, relationalDatabaseSnapshotName=snap, tags=[label],
    )["operations"]
    ctx.on_cleanup(lambda name=snap: _remove_snapshot(ls, name))
    kinds = [(o["resourceName"], o["resourceType"], o["operationType"]) for o in started]
    assert (snap, "RelationalDatabaseSnapshot", "CreateRelationalDatabaseSnapshot") in kinds, (
        f"create answered operations {kinds!r}"
    )

    got = _poll(lambda: _snapshot(ls, snap), lambda s: s is not None and s["state"] == "available",
                _within(ctx, _SNAPSHOT_BUDGET_S, _GONE_BUDGET_S), f"snapshot {snap} available")
    arn_shape = rf"arn:aws[\w-]*:lightsail:{re.escape(ctx.region)}:{ctx.account}:RelationalDatabaseSnapshot/[\w-]+"
    assert re.fullmatch(arn_shape, got["arn"]), f"snapshot arn {got['arn']!r} is not a snapshot ARN"
    facts = {k: got.get(k) for k in ("name", "resourceType", "fromRelationalDatabaseName",
                                    "fromRelationalDatabaseArn", "fromRelationalDatabaseBundleId",
                                    "fromRelationalDatabaseBlueprintId", "engine", "engineVersion")}
    expected = {"name": snap, "resourceType": "RelationalDatabaseSnapshot",
                "fromRelationalDatabaseName": db, "fromRelationalDatabaseArn": source["arn"],
                "fromRelationalDatabaseBundleId": bundle,
                "fromRelationalDatabaseBlueprintId": blueprint,
                "engine": source["engine"], "engineVersion": source["engineVersion"]}
    assert facts == expected, f"snapshot reported {facts!r}, expected {expected!r}"
    assert got["location"]["regionName"] == ctx.region, f"snapshot location {got['location']!r}"
    assert label in got["tags"], f"snapshot tags {got['tags']!r} lack {label!r}"

    listed = _poll(lambda: _listing(ls), lambda found: snap in found,
                   _within(ctx, 120, _GONE_BUDGET_S), f"snapshot {snap} listed")
    keys = ("arn", "name", "fromRelationalDatabaseName", "state", "engine")
    row = {k: listed[snap].get(k) for k in keys}
    read_row = {k: got.get(k) for k in keys}
    assert row == read_row, f"listed snapshot {row!r} differs from the single read {read_row!r}"

    ended = ls.delete_relational_database_snapshot(relationalDatabaseSnapshotName=snap)["operations"]
    kinds = [(o["resourceName"], o["operationType"]) for o in ended]
    assert (snap, "DeleteRelationalDatabaseSnapshot") in kinds, f"delete answered {kinds!r}"
    _poll(lambda: _snapshot(ls, snap), lambda s: s is None, _within(ctx, 300, _GONE_BUDGET_S),
          f"snapshot {snap} gone")
    missing = "The RelationalDatabaseSnapshot does not exist: <name>"
    code, message = _refused(
        lambda: ls.get_relational_database_snapshot(relationalDatabaseSnapshotName=snap))
    read = (code, _template(message, snap))
    assert read == ("NotFoundException", missing), f"reading the deleted snapshot answered {read!r}"
    code, message = _refused(lambda: ls.delete_relational_database_snapshot(
        relationalDatabaseSnapshotName=snap))
    again = (code, _template(message, snap))
    assert again == ("NotFoundException", missing), f"deleting it again answered {again!r}"
    _poll(lambda: _listing(ls), lambda found: snap not in found, _within(ctx, 120, _GONE_BUDGET_S),
          f"snapshot {snap} unlisted")

    still = _database(ls, db)
    assert still is not None and still["arn"] == source["arn"], (
        f"source database after the snapshot delete read {still!r}"
    )
    _remove_database(ls, db)
    _poll(lambda: _database(ls, db), lambda d: d is None, _within(ctx, _GONE_BUDGET_S, 30),
          f"database {db} gone")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
