"""research-gui-session-start-stop-operations-succeed."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "research-gui-session-start-stop-operations-succeed"
GROUP = "gui-session"
SERVICES = ["lightsail"]
_RUNNING_BUDGET_S = 900.0
_OPERATION_BUDGET_S = 300.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _research_image(ls) -> tuple[str, str]:
    """The research desktop blueprint and the smallest research bundle the Region offers."""
    blueprints = [b for b in ls.get_blueprints(appCategory="LfR")["blueprints"] if b.get("isActive")]
    desktop = [b["blueprintId"] for b in blueprints if b.get("type") == "os"]
    bundles = [b for b in ls.get_bundles(appCategory="LfR")["bundles"] if b.get("isActive")]
    assert desktop and bundles, f"no research blueprint or bundle: {blueprints!r} {bundles!r}"
    return desktop[0], min(bundles, key=lambda b: b["price"])["bundleId"]


def _zone(ls, region: str) -> str:
    """The first available Lightsail zone of the Region."""
    for r in ls.get_regions(includeAvailabilityZones=True)["regions"]:
        if r["name"] == region:
            zones = [z["zoneName"] for z in r.get("availabilityZones", []) if z.get("state") == "available"]
            assert zones, f"the Region lists no available zone: {r!r}"
            return zones[0]
    raise AssertionError(f"GetRegions does not list {region!r}")


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, at least half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _await_running(ls, name: str, budget_s: float, cap_s: float) -> None:
    deadline = time.monotonic() + budget_s
    state = None
    while time.monotonic() < deadline:
        state = ls.get_instance_state(instanceName=name)["state"]["name"]
        if state == "running":
            return
        time.sleep(2)
    if budget_s < cap_s and state in (None, "pending"):
        raise TimeoutError(
            f"instance never reached running; last state {state!r}: "
            "the run budget ended first; not graded"
        )
    raise AssertionError(f"instance never reached running; last state {state!r}")


def _settle(ls, op_id: str, budget_s: float, cap_s: float) -> dict:
    """The operation once it is terminal."""
    deadline = time.monotonic() + budget_s
    op = None
    while time.monotonic() < deadline:
        op = ls.get_operation(operationId=op_id)["operation"]
        if op.get("isTerminal"):
            return op
        time.sleep(2)
    if budget_s < cap_s:
        raise TimeoutError(
            f"operation never became terminal: {op!r}: the run budget ended first; not graded"
        )
    raise AssertionError(f"operation never became terminal: {op!r}")


def _delete_instance(ls, name: str) -> None:
    """Delete the instance and wait until a read no longer finds it."""
    ls.delete_instance(instanceName=name, forceDeleteAddOns=True)
    for _ in range(90):
        try:
            ls.get_instance(instanceName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"instance {name} still readable after its delete")


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Starting and stopping a research computer's GUI session each run an operation that succeeds,
    the started session is listed with one primary display, and both operations stay on record.
    """
    ls = ctx.client("lightsail")
    blueprint, bundle = _research_image(ls)
    name = ctx.unique_name("sim2real-behav-lfr-")

    ls.create_instances(
        instanceNames=[name], availabilityZone=_zone(ls, ctx.region), blueprintId=blueprint,
        bundleId=bundle, tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _delete_instance(ls, name), "NotFoundException"))
    _await_running(ls, name, budget_s=_budget_s(ctx, _RUNNING_BUDGET_S, 2 * _OPERATION_BUDGET_S),
                   cap_s=_RUNNING_BUDGET_S)

    started = ls.start_gui_session(resourceName=name)["operations"]
    assert len(started) == 1, f"StartGUISession returned {len(started)} operations: {started!r}"
    start_op = started[0]
    assert (start_op["operationType"], start_op["resourceName"], start_op["resourceType"]) == (
        "StartGUISession", name, "Instance"
    ), f"start operation described {start_op!r}"
    assert start_op["errorCode"] == "", f"an accepted start carried errorCode {start_op['errorCode']!r}"
    start_done = _settle(ls, start_op["id"], budget_s=_budget_s(ctx, _OPERATION_BUDGET_S, 60),
                         cap_s=_OPERATION_BUDGET_S)
    assert (start_done["status"], start_done.get("errorCode", "")) == ("Succeeded", ""), (
        f"the start operation ended as {start_done!r}"
    )

    access = ls.create_gui_session_access_details(resourceName=name)
    primaries = [s for s in access["sessions"] if s.get("isPrimary")]
    assert (access["resourceName"], len(primaries)) == (name, 1), (
        f"access details named {access['resourceName']!r} with {len(primaries)} primary sessions"
    )
    assert access["failureReason"] == "", f"a started session reported {access['failureReason']!r}"

    stop_op = ls.stop_gui_session(resourceName=name)["operations"][0]
    assert (stop_op["operationType"], stop_op["errorCode"]) == ("StopGUISession", ""), (
        f"stop operation described {stop_op!r}"
    )
    stop_done = _settle(ls, stop_op["id"], budget_s=_budget_s(ctx, _OPERATION_BUDGET_S, 60),
                        cap_s=_OPERATION_BUDGET_S)
    assert (stop_done["status"], stop_done.get("errorCode", "")) == ("Succeeded", ""), (
        f"the stop operation ended as {stop_done!r}"
    )

    history = ls.get_operations_for_resource(resourceName=name)["operations"]
    by_id = {op["id"]: (op["operationType"], op["status"]) for op in history}
    assert by_id.get(start_op["id"]) == ("StartGUISession", "Succeeded"), (
        f"the resource's history shows the start as {by_id.get(start_op['id'])!r}"
    )
    assert by_id.get(stop_op["id"]) == ("StopGUISession", "Succeeded"), (
        f"the resource's history shows the stop as {by_id.get(stop_op['id'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
