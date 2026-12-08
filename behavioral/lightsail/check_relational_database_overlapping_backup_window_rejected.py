"""relational-database-overlapping-backup-window-rejected."""
from __future__ import annotations

import datetime as dt
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "relational-database-overlapping-backup-window-rejected"
GROUP = "relational-database"
SERVICES = ["lightsail"]

_READY_BUDGET_S = 1500
_REMOVAL_BUDGET_S = 600
_STEP_BUDGET_S = 300
_BACKUP_WINDOW = "16:00-16:30"
_MAINTENANCE_WINDOW = "Tue:17:00-Tue:17:30"
_CLASHING_BACKUP_WINDOW = "17:00-17:30"
_OVERLAP_MESSAGE = (
    "The preferredBackupWindow and the preferredMaintenanceWindow parameters cannot overlap."
)


def _bounded(ctx, wanted_s: float, keep_s: float) -> float:
    """``wanted_s``, cut so ``keep_s`` of the check's time stays for what follows (floor 60 s)."""
    left = ctx.time_left()
    if left is None:
        return wanted_s
    return max(60.0, min(wanted_s, left - keep_s))


def _poll(read, done, budget_s: float, what: str):
    """Call ``read()`` until ``done(value)``; read first, back off from 2 s to 20 s, raise on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _database(ls, name: str):
    """The database record, or None once Lightsail reports it missing."""
    try:
        return ls.get_relational_database(relationalDatabaseName=name)["relationalDatabase"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return None
        raise


def _drop(ls, name: str, budget_s: float):
    """Cleanup: delete the database without a final snapshot and wait until it is gone."""

    def undo() -> None:
        try:
            ls.delete_relational_database(relationalDatabaseName=name, skipFinalSnapshot=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
        _poll(lambda: _database(ls, name), lambda db: db is None, budget_s, f"removal of {name}")

    return undo


def _failure(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success is an AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _all_events(ls, name: str) -> list:
    events, token = [], None
    while True:
        kwargs = {"relationalDatabaseName": name, "durationInMinutes": 120}
        if token:
            kwargs["pageToken"] = token
        page = ls.get_relational_database_events(**kwargs)
        events += page["relationalDatabaseEvents"]
        token = page.get("nextPageToken")
        if not token:
            return events


@tags("axis:rejection", "cap:c2", "concern:metrics", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """A backup window overlapping the maintenance window is refused and the applied windows stay;
    the accepted update completes as an operation, and any events or CPU datapoints returned belong
    to the database and the query window (neither list is required to be non-empty).

    Reference: https://docs.aws.amazon.com/lightsail/latest/userguide/amazon-lightsail-changing-preferred-maintenance-and-backup-windows.html
    """
    ls = ctx.client("lightsail")
    name = ctx.unique_name("sim2real-dbwin-")

    offered = [b for b in ls.get_relational_database_bundles()["bundles"] if b["isActive"]]
    assert offered, "no active database bundle is offered in this Region"
    bundle = sorted(offered, key=lambda b: (b["price"], b["bundleId"]))[0]["bundleId"]
    engines = [b["blueprintId"] for b in ls.get_relational_database_blueprints()["blueprints"]
               if b["engine"] == "mysql" and b["isEngineDefault"]]
    assert len(engines) == 1, f"expected one default MySQL blueprint, got {engines!r}"

    started = dt.datetime.now(dt.timezone.utc)
    ls.create_relational_database(
        relationalDatabaseName=name, relationalDatabaseBlueprintId=engines[0],
        relationalDatabaseBundleId=bundle, masterDatabaseName="inventory", masterUsername="dbowner",
        publiclyAccessible=False, tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(_drop(ls, name, _REMOVAL_BUDGET_S))
    _poll(lambda: _database(ls, name), lambda db: db is not None and db["state"] == "available",
          _bounded(ctx, _READY_BUDGET_S, _REMOVAL_BUDGET_S + _STEP_BUDGET_S), f"{name} available")

    # Positive control: non-overlapping windows, applied immediately.
    ops = ls.update_relational_database(
        relationalDatabaseName=name, preferredBackupWindow=_BACKUP_WINDOW,
        preferredMaintenanceWindow=_MAINTENANCE_WINDOW, applyImmediately=True,
    )["operations"]
    assert len(ops) == 1, f"update returned {len(ops)} operations: {ops!r}"
    op = ops[0]
    assert (op["resourceName"], op["resourceType"], op["operationType"]) == (
        name, "RelationalDatabase", "UpdateRelationalDatabase"), f"update operation was {op!r}"
    finished = _poll(lambda: ls.get_operation(operationId=op["id"])["operation"],
                     lambda o: o["isTerminal"], _STEP_BUDGET_S, f"operation {op['id']} terminal")
    assert (finished["status"], finished["resourceName"]) == ("Succeeded", name), (
        f"update operation ended as {finished!r}"
    )
    # The maintenance window reads back with its day names lowercased.
    applied = (_BACKUP_WINDOW, _MAINTENANCE_WINDOW.lower())
    db = _poll(lambda: _database(ls, name),
               lambda d: (d["preferredBackupWindow"], d["preferredMaintenanceWindow"]) == applied,
               _STEP_BUDGET_S, f"windows {applied!r} applied")
    assert (db["engine"], db["relationalDatabaseBundleId"], db["masterUsername"]) == (
        "mysql", bundle, "dbowner"), f"database settings drifted: {db!r}"

    got = _failure(lambda: ls.update_relational_database(
        relationalDatabaseName=name, preferredBackupWindow=_CLASHING_BACKUP_WINDOW,
        applyImmediately=True,
    ))
    assert got == ("InvalidInputException", _OVERLAP_MESSAGE), f"overlapping window answered {got!r}"
    after = _database(ls, name)
    kept = (after["preferredBackupWindow"], after["preferredMaintenanceWindow"])
    assert kept == applied, f"windows after the refusal were {kept!r}, expected {applied!r}"

    events = _all_events(ls, name)
    strangers = [e for e in events if e["resource"] != name]
    assert not strangers, f"events of other resources were returned: {strangers!r}"
    hollow = [e for e in events if not e["message"] or not isinstance(e["eventCategories"], list)]
    assert not hollow, f"events without a message or category list: {hollow!r}"

    low = started - dt.timedelta(minutes=6)
    high = dt.datetime.now(dt.timezone.utc)
    cpu = ls.get_relational_database_metric_data(
        relationalDatabaseName=name, metricName="CPUUtilization", period=60, startTime=low,
        endTime=high, unit="Percent", statistics=["Average"],
    )
    assert cpu["metricName"] == "CPUUtilization", f"metricName echoed {cpu['metricName']!r}"
    odd = [p for p in cpu["metricData"]
           if p["unit"] != "Percent" or not 0.0 <= p["average"] <= 100.0
           or not low <= p["timestamp"] <= high]
    assert not odd, f"datapoints outside unit, range or window [{low}, {high}]: {odd!r}"

    ls.delete_relational_database(relationalDatabaseName=name, skipFinalSnapshot=True)
    _poll(lambda: _database(ls, name), lambda d: d is None, _REMOVAL_BUDGET_S, f"removal of {name}")
    code, message = _failure(lambda: ls.get_relational_database_events(relationalDatabaseName=name))
    assert code == "NotFoundException", f"events of the deleted database answered {code!r}"
    assert message.endswith(name), f"not-found message does not name the database: {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
