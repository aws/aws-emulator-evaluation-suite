"""gui-session-start-stop-on-research-computer."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gui-session-start-stop-on-research-computer"
GROUP = "gui-session"
SERVICES = ["lightsail"]

_RUNNING_WAIT_S = 900
_SESSION_WAIT_S = 900
_GONE_WAIT_S = 300
_GUI_FAILED = ("failedInstanceCreation", "failedStartingGUISession", "failedStoppingGUISession")
_OPERATION_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# The smallest Lightsail for Research bundle and its Ubuntu desktop blueprint.
_BUNDLE = "app_standard_xl_1_0"
_BLUEPRINT = "lfr_ubuntu_1_0"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, at least half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _poll(ctx, read, done, what: str, budget_s: float, final=lambda _value: False):
    """Read until ``done(value)`` holds, then return the value; raise when the budget runs out."""
    timeout_s = _budget_s(ctx, budget_s, 120)
    deadline = time.monotonic() + timeout_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            if timeout_s < budget_s and not final(value):
                raise TimeoutError(f"{what} never held: the run budget ended first; not graded")
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _delete_instance(ls, name: str) -> None:
    """Delete the computer and wait until a read answers not-found."""
    ls.delete_instance(instanceName=name, forceDeleteAddOns=True)
    deadline = time.monotonic() + _GONE_WAIT_S
    while True:
        try:
            ls.get_instance(instanceName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"computer {name!r} still readable {_GONE_WAIT_S}s after delete")
        time.sleep(2)


def _only_operation(resp: dict, name: str, op_type: str) -> dict:
    """The single operation a one-resource call answers with, checked against its request."""
    ops = resp["operations"]
    assert len(ops) == 1, f"{op_type} on one computer answered {len(ops)} operations: {ops!r}"
    op = ops[0]
    got = (op["resourceName"], op["resourceType"], op["operationType"])
    assert got == (name, "Instance", op_type), f"{op_type} answered operation {got!r}"
    assert not op.get("errorCode"), f"{op_type} answered a failed operation: {op!r}"
    assert isinstance(op.get("id"), str) and _OPERATION_ID.fullmatch(op["id"]), (
        f"{op_type} answered an operation id that is not a UUID: {op.get('id')!r}"
    )
    return op


def _settled(ls, op_id: str) -> dict:
    return ls.get_operation(operationId=op_id)["operation"]


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Starting a GUI session on a research computer answers one operation for that computer and
    yields a primary session URL; stopping it answers one operation and the session reads stopped.
    """
    ls = ctx.client("lightsail")
    name = ctx.unique_name("sim2real-behav-gui-lfr-")
    zone = next(
        z["zoneName"]
        for r in ls.get_regions(includeAvailabilityZones=True)["regions"]
        if r["name"] == ctx.region
        for z in r["availabilityZones"]
        if z["state"] == "available"
    )

    ls.create_instances(
        instanceNames=[name],
        availabilityZone=zone,
        blueprintId=_BLUEPRINT,
        bundleId=_BUNDLE,
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _delete_instance(ls, name), "NotFoundException"))
    _poll(
        ctx,
        lambda: ls.get_instance(instanceName=name)["instance"]["state"]["name"],
        lambda s: s == "running",
        f"computer {name!r} running",
        _RUNNING_WAIT_S,
        final=lambda s: s != "pending",
    )

    start = _only_operation(ls.start_gui_session(resourceName=name), name, "StartGUISession")
    done = _poll(
        ctx, lambda: _settled(ls, start["id"]), lambda o: o["isTerminal"],
        "StartGUISession operation terminal", _SESSION_WAIT_S,
    )
    assert done["status"] == "Succeeded", f"StartGUISession settled as {done!r}"

    access = _poll(
        ctx,
        lambda: ls.create_gui_session_access_details(resourceName=name),
        lambda a: a["status"] in ("started", "failedStartingGUISession"),
        "GUI session started",
        _SESSION_WAIT_S,
        final=lambda a: a["status"] in _GUI_FAILED,
    )
    assert access["status"] == "started", f"GUI session ended as {access['status']!r}"
    assert access["resourceName"] == name, f"access details name {access['resourceName']!r}"
    primary = [s for s in access["sessions"] if s["isPrimary"]]
    assert len(primary) == 1, f"expected one primary session, got {access['sessions']!r}"
    assert primary[0]["url"].startswith("https://"), "the primary session URL is not https"

    stop = _only_operation(ls.stop_gui_session(resourceName=name), name, "StopGUISession")
    assert stop["id"] != start["id"], "StopGUISession reused the start operation's id"
    done = _poll(
        ctx, lambda: _settled(ls, stop["id"]), lambda o: o["isTerminal"],
        "StopGUISession operation terminal", _SESSION_WAIT_S,
    )
    assert done["status"] == "Succeeded", f"StopGUISession settled as {done!r}"

    after = _poll(
        ctx,
        lambda: ls.create_gui_session_access_details(resourceName=name)["status"],
        lambda s: s in ("stopped", "failedStoppingGUISession"),
        "GUI session stopped",
        _SESSION_WAIT_S,
        final=lambda s: s in _GUI_FAILED,
    )
    assert after == "stopped", f"GUI session after the stop reads {after!r}"

    recorded = {
        op["id"]: op["operationType"]
        for op in ls.get_operations_for_resource(resourceName=name)["operations"]
    }
    assert recorded.get(start["id"]) == "StartGUISession", f"start not recorded: {recorded!r}"
    assert recorded.get(stop["id"]) == "StopGUISession", f"stop not recorded: {recorded!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
