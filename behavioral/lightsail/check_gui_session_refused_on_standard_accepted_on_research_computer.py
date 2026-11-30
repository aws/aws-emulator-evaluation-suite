"""gui-session-refused-on-standard-accepted-on-research-computer."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gui-session-refused-on-standard-accepted-on-research-computer"
GROUP = "gui-session"
SERVICES = ["lightsail"]

_RUNNING_WAIT_S = 900
_SESSION_WAIT_S = 900
_GONE_WAIT_S = 300
_GUI_FAILED = ("failedInstanceCreation", "failedStartingGUISession", "failedStoppingGUISession")
_GUI_OPS = {"StartGUISession", "StopGUISession"}
_NOT_RESEARCH = re.compile(r"\S+ isn't a Lightsail for Research resource\.")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _assert_not_research(what: str, refusal: tuple[str, str]) -> None:
    """The refusal a GUI call on a non-research instance gets: its code and fixed wording."""
    code, message = refusal
    assert code == "InvalidInputException", f"{what} on a standard instance answered {refusal!r}"
    assert _NOT_RESEARCH.fullmatch(message), f"{what} on a standard instance said {message!r}"


def _accepted(ctx, ls, resp: dict, name: str, op_type: str) -> None:
    """One operation for ``name`` was answered, and it settles as Succeeded."""
    ops = resp["operations"]
    assert len(ops) == 1, f"{op_type} on a research computer answered {ops!r}"
    op = ops[0]
    got = (op["resourceName"], op["resourceType"], op["operationType"])
    assert got == (name, "Instance", op_type), f"{op_type} answered operation {got!r}"
    assert isinstance(op.get("id"), str) and _UUID.fullmatch(op["id"]), (
        f"{op_type} answered an operation id that is not a UUID: {op.get('id')!r}"
    )
    final = _poll(
        ctx,
        lambda: ls.get_operation(operationId=op["id"])["operation"],
        lambda o: o["isTerminal"],
        f"{op_type} operation terminal",
        _SESSION_WAIT_S,
    )
    assert final["status"] == "Succeeded", f"{op_type} on a research computer settled as {final!r}"


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, at least half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _poll(ctx, read, done, what: str, budget_s: float, final=lambda _value: False):
    """Read until ``done(value)`` holds and return the value; raise once the budget is spent."""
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


def _state(ls, name: str) -> str:
    return ls.get_instance(instanceName=name)["instance"]["state"]["name"]


def _delete_instance(ls, name: str) -> None:
    """Delete the instance and wait until a read answers not-found."""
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
            raise AssertionError(f"instance {name!r} still readable {_GONE_WAIT_S}s after delete")
        time.sleep(2)


def _operation_types(ls, name: str) -> set[str]:
    """Every operation type Lightsail recorded against the named resource."""
    types: set[str] = set()
    token = None
    while True:
        kwargs = {"resourceName": name}
        if token:
            kwargs["pageToken"] = token
        page = ls.get_operations_for_resource(**kwargs)
        types |= {op["operationType"] for op in page["operations"]}
        token = page.get("nextPageToken")
        if not token:
            return types


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A GUI session is refused on a running standard instance, which has no desktop to stream,
    and no GUI operation is recorded against it, while the same start, access-details and stop
    calls are accepted on a research computer in the same zone.
    """
    ls = ctx.client("lightsail")
    std = ctx.unique_name("sim2real-behav-gui-std-")
    lfr = ctx.unique_name("sim2real-behav-gui-ctl-")
    zone = next(
        z["zoneName"]
        for r in ls.get_regions(includeAvailabilityZones=True)["regions"]
        if r["name"] == ctx.region
        for z in r["availabilityZones"]
        if z["state"] == "available"
    )

    for name, blueprint, bundle in (
        (std, "amazon_linux_2023", "nano_3_0"),
        (lfr, "lfr_ubuntu_1_0", "app_standard_xl_1_0"),
    ):
        ls.create_instances(
            instanceNames=[name],
            availabilityZone=zone,
            blueprintId=blueprint,
            bundleId=bundle,
            tags=[{"key": "sim2real", "value": CHECK}],
        )
        ctx.on_cleanup(
            _teardown(lambda n=name: _delete_instance(ls, n), "NotFoundException")
        )
    for name in (std, lfr):
        _poll(ctx, lambda n=name: _state(ls, n), lambda s: s == "running",
              f"instance {name!r} running", _RUNNING_WAIT_S, final=lambda s: s != "pending")

    _accepted(ctx, ls, ls.start_gui_session(resourceName=lfr), lfr, "StartGUISession")
    _assert_not_research("StartGUISession", _refusal(lambda: ls.start_gui_session(resourceName=std)))

    access = _poll(
        ctx,
        lambda: ls.create_gui_session_access_details(resourceName=lfr),
        lambda a: a["status"] in ("started", "failedStartingGUISession"),
        "research computer GUI session started",
        _SESSION_WAIT_S,
        final=lambda a: a["status"] in _GUI_FAILED,
    )
    assert access["status"] == "started", f"research computer session reads {access['status']!r}"
    _assert_not_research(
        "CreateGUISessionAccessDetails",
        _refusal(lambda: ls.create_gui_session_access_details(resourceName=std)),
    )

    _accepted(ctx, ls, ls.stop_gui_session(resourceName=lfr), lfr, "StopGUISession")
    _assert_not_research("StopGUISession", _refusal(lambda: ls.stop_gui_session(resourceName=std)))

    recorded = _operation_types(ls, std)
    assert "CreateInstance" in recorded, f"the instance's own create is not recorded: {recorded!r}"
    assert not recorded & _GUI_OPS, f"a refused GUI call left operations {recorded & _GUI_OPS!r}"
    assert _GUI_OPS <= _operation_types(ls, lfr), "the research computer lacks its GUI operations"
    assert _state(ls, std) == "running", "the instance left 'running' after the refused calls"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
