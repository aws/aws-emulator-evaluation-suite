"""relational-database-dynamic-parameter-update-reads-back."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "relational-database-dynamic-parameter-update-reads-back"
GROUP = "parameters"
SERVICES = ["lightsail"]

_READY_DEADLINE_S = 1500
_REMOVAL_DEADLINE_S = 600
_TUNED = "wait_timeout"
_UNTOUCHED = "connect_timeout"


def _seconds_for(ctx, keep_s: float, cap_s: float) -> float:
    """How long a wait may run: at most ``cap_s``, leaving ``keep_s`` of the check's time."""
    remaining = ctx.time_left()
    if remaining is None:
        return cap_s
    return max(min(cap_s, remaining - keep_s), 60.0)


def _db_state(ls, db: str):
    """Current state of database ``db``; None when Lightsail reports it not found."""
    try:
        return ls.get_relational_database(relationalDatabaseName=db)["relationalDatabase"]["state"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return None
        raise


def _until(probe, accept, limit_s: float, label: str):
    """Call ``probe`` until ``accept`` holds on its result; raise after ``limit_s`` seconds."""
    stop_at = time.monotonic() + limit_s
    pause = 1.0
    while True:
        seen = probe()
        if accept(seen):
            return seen
        if time.monotonic() >= stop_at:
            raise AssertionError(f"{label}: still {seen!r} after {limit_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _delete_settled(ls, db: str) -> None:
    """Delete ``db`` once it is not modifying, retrying a modifying-state refusal at most 10 times."""
    for attempt in range(10):
        _until(lambda: _db_state(ls, db), lambda s: s in ("available", None), _REMOVAL_DEADLINE_S,
               f"database {db} settling before removal")
        try:
            ls.delete_relational_database(relationalDatabaseName=db, skipFinalSnapshot=True)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "OperationFailureException" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 30))


def _remove_database(ls, db: str):
    """Teardown deleting ``db`` without a final snapshot and waiting until it is not found."""

    def undo() -> None:
        _delete_settled(ls, db)
        _until(lambda: _db_state(ls, db), lambda s: s is None, _REMOVAL_DEADLINE_S,
               f"database {db} removal")

    return undo


def _all_parameters(ls, db: str) -> dict:
    """Every parameter of ``db`` keyed by name, following pageToken to the last page."""
    found: dict = {}
    token = None
    for _ in range(50):
        req = {"relationalDatabaseName": db}
        if token:
            req["pageToken"] = token
        page = ls.get_relational_database_parameters(**req)
        for param in page["parameters"]:
            found[param["parameterName"]] = param
        token = page.get("nextPageToken")
        if not token:
            return found
    raise AssertionError(f"parameter listing of {db} still paging after 50 pages")


def _mysql_choice(ls) -> tuple[str, str]:
    """Engine-default MySQL blueprint id and the lowest-priced active database bundle id."""
    defaults = [
        bp["blueprintId"]
        for bp in ls.get_relational_database_blueprints()["blueprints"]
        if bp["engine"] == "mysql" and bp["isEngineDefault"]
    ]
    assert defaults, "Lightsail offers no engine-default mysql database blueprint"
    active = [bd for bd in ls.get_relational_database_bundles()["bundles"] if bd["isActive"]]
    assert active, "Lightsail offers no active database bundle"
    cheapest = sorted(active, key=lambda bd: (bd["price"], bd["bundleId"]))[0]
    return defaults[0], cheapest["bundleId"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A dynamic MySQL parameter updated with the immediate apply method reads back with its new
    value from GetRelationalDatabaseParameters, while a parameter left out of the update keeps its.
    """
    ls = ctx.client("lightsail")
    db = ctx.unique_name("sim2real-lsparams-")
    blueprint, bundle = _mysql_choice(ls)

    ls.create_relational_database(
        relationalDatabaseName=db,
        relationalDatabaseBlueprintId=blueprint,
        relationalDatabaseBundleId=bundle,
        masterDatabaseName="appdata",
        masterUsername="dbowner",
        publiclyAccessible=False,
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(_remove_database(ls, db))
    _until(lambda: _db_state(ls, db), lambda s: s == "available",
           _seconds_for(ctx, _REMOVAL_DEADLINE_S + 120, _READY_DEADLINE_S), f"database {db}")

    before = _all_parameters(ls, db)
    for name in (_TUNED, _UNTOUCHED):
        assert name in before, f"{name!r} missing from the {len(before)} listed parameters"
    tuned = before[_TUNED]
    assert tuned.get("isModifiable") is True, f"{_TUNED} is not listed as modifiable: {tuned!r}"
    wanted = "7200" if tuned.get("parameterValue") != "7200" else "3600"
    untouched_value = before[_UNTOUCHED].get("parameterValue")

    reply = ls.update_relational_database_parameters(
        relationalDatabaseName=db,
        parameters=[{"parameterName": _TUNED, "parameterValue": wanted, "applyMethod": "immediate"}],
    )
    ops = reply["operations"]
    assert len(ops) == 1, f"update returned {len(ops)} operations: {ops!r}"
    op = ops[0]
    assert (op["operationType"], op["resourceType"], op["resourceName"]) == (
        "UpdateRelationalDatabaseParameters", "RelationalDatabase", db
    ), f"update operation described {op!r}"
    assert op.get("status") != "Failed", f"update operation failed: {op!r}"

    after = _until(lambda: _all_parameters(ls, db),
                   lambda ps: ps.get(_TUNED, {}).get("parameterValue") == wanted,
                   _seconds_for(ctx, _REMOVAL_DEADLINE_S, 600), f"{_TUNED} reading {wanted}")
    assert after[_UNTOUCHED].get("parameterValue") == untouched_value, (
        f"{_UNTOUCHED} moved from {untouched_value!r} to {after[_UNTOUCHED].get('parameterValue')!r}"
    )
    assert set(after) == set(before), (
        f"parameter names changed: added {sorted(set(after) - set(before))!r}, "
        f"dropped {sorted(set(before) - set(after))!r}"
    )

    _delete_settled(ls, db)
    _until(lambda: _db_state(ls, db), lambda s: s is None, _REMOVAL_DEADLINE_S,
           f"database {db} removal")
    try:
        ls.get_relational_database_parameters(relationalDatabaseName=db)
    except ClientError as exc:
        message = exc.response["Error"].get("Message", "").replace(db, "<name>")
        got = (exc.response["Error"]["Code"], message)
    else:
        raise AssertionError("parameters of the deleted database were still served")
    assert got == ("NotFoundException", "The RelationalDatabase does not exist: <name>"), (
        f"parameters of the deleted database answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
