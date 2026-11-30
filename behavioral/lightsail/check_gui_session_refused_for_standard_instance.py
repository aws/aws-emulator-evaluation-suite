"""gui-session-refused-for-standard-instance."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gui-session-refused-for-standard-instance"
GROUP = "gui-session"
SERVICES = ["lightsail"]
_RUNNING_BUDGET_S = 900.0
_OPERATION_BUDGET_S = 300.0
_GUI_OPERATIONS = {"StartGUISession", "StopGUISession"}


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _expect_refusal(got: tuple[str, str], code: str, prefix: str, suffix: str, what: str) -> None:
    """Assert the code exactly and the message as fixed text around the resource name."""
    err_code, message = got
    assert err_code == code and message.startswith(prefix) and message.endswith(suffix), (
        f"{what} gave {got!r}, expected {code} with {prefix!r}<name>{suffix!r}"
    )


def _images(ls) -> tuple[tuple[str, str], tuple[str, str]]:
    """(blueprint, bundle) for a standard Linux instance and for a research computer."""
    os_blueprints = [
        b["blueprintId"] for b in ls.get_blueprints()["blueprints"]
        if b.get("isActive") and b.get("type") == "os" and b.get("platform") == "LINUX_UNIX"
    ]
    os_bundles = [
        b for b in ls.get_bundles()["bundles"]
        if b.get("isActive") and "LINUX_UNIX" in b.get("supportedPlatforms", [])
        and not b.get("supportedAppCategories") and "ipv6" not in b["bundleId"]
    ]
    lfr_blueprints = [
        b["blueprintId"] for b in ls.get_blueprints(appCategory="LfR")["blueprints"]
        if b.get("isActive") and b.get("type") == "os"
    ]
    lfr_bundles = [b for b in ls.get_bundles(appCategory="LfR")["bundles"] if b.get("isActive")]
    assert os_blueprints and os_bundles and lfr_blueprints and lfr_bundles, (
        f"missing an image: {os_blueprints!r} {len(os_bundles)} {lfr_blueprints!r} {len(lfr_bundles)}"
    )
    cheapest = lambda bundles: min(bundles, key=lambda b: b["price"])["bundleId"]  # noqa: E731
    return (os_blueprints[0], cheapest(os_bundles)), (lfr_blueprints[0], cheapest(lfr_bundles))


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


def _await_running(ls, names: list[str], budget_s: float, cap_s: float) -> None:
    deadline = time.monotonic() + budget_s
    states: dict = {}
    while time.monotonic() < deadline:
        states = {n: ls.get_instance_state(instanceName=n)["state"]["name"] for n in names}
        if set(states.values()) == {"running"}:
            return
        time.sleep(2)
    if budget_s < cap_s and set(states.values()) <= {"pending", "running"}:
        raise TimeoutError(
            f"instances never all reached running: {states!r}: "
            "the run budget ended first; not graded"
        )
    raise AssertionError(f"instances never all reached running: {states!r}")


def _settle(ls, op_id: str, budget_s: float, cap_s: float) -> dict:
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


@tags("axis:rejection", "cap:c2", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GUI session calls on a standard instance are refused as not a research resource while a
    research computer accepts StopGUISession and records it in its operation history, and once the
    instance is deleted the refusal says not found.
    """
    ls = ctx.client("lightsail")
    (os_bp, os_bundle), (lfr_bp, lfr_bundle) = _images(ls)
    standard = ctx.unique_name("sim2real-behav-std-")
    research = ctx.unique_name("sim2real-behav-lfr-")
    zone = _zone(ls, ctx.region)
    created = datetime.datetime.now(datetime.timezone.utc)

    ls.create_instances(instanceNames=[research], availabilityZone=zone, blueprintId=lfr_bp,
                        bundleId=lfr_bundle, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: _delete_instance(ls, research), "NotFoundException"))
    ls.create_instances(instanceNames=[standard], availabilityZone=zone, blueprintId=os_bp,
                        bundleId=os_bundle, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: _delete_instance(ls, standard), "NotFoundException"))
    _await_running(ls, [research, standard],
                   budget_s=_budget_s(ctx, _RUNNING_BUDGET_S, 2 * _OPERATION_BUDGET_S),
                   cap_s=_RUNNING_BUDGET_S)

    control = ls.stop_gui_session(resourceName=research)["operations"][0]
    settled = _settle(ls, control["id"], budget_s=_budget_s(ctx, _OPERATION_BUDGET_S, 120),
                      cap_s=_OPERATION_BUDGET_S)
    assert (settled["operationType"], settled["status"]) == ("StopGUISession", "Succeeded"), (
        f"the research computer's StopGUISession ended as {settled!r}"
    )

    research_history = ls.get_operations_for_resource(resourceName=research)["operations"]
    research_gui = {op["id"]: op["operationType"] for op in research_history
                    if op["operationType"] in _GUI_OPERATIONS}
    assert research_gui.get(control["id"]) == "StopGUISession", (
        f"the research computer's history lists GUI operations {sorted(research_gui.values())!r}"
    )

    not_research = (
        "InvalidInputException", "sim2real-behav-std-", " isn't a Lightsail for Research resource."
    )
    _expect_refusal(_refusal(lambda: ls.start_gui_session(resourceName=standard)),
                    *not_research, "StartGUISession on a standard instance")
    _expect_refusal(_refusal(lambda: ls.stop_gui_session(resourceName=standard)),
                    *not_research, "StopGUISession on a standard instance")
    _expect_refusal(_refusal(lambda: ls.create_gui_session_access_details(resourceName=standard)),
                    *not_research, "CreateGUISessionAccessDetails on a standard instance")

    history = ls.get_operations_for_resource(resourceName=standard)["operations"]
    gui_ops = [op["operationType"] for op in history if op["operationType"] in _GUI_OPERATIONS]
    assert gui_ops == [], f"refused GUI calls left operations on the standard instance: {gui_ops!r}"
    metrics = ls.get_instance_metric_data(
        instanceName=standard, metricName="CPUUtilization", period=300,
        startTime=created - datetime.timedelta(hours=2), endTime=created - datetime.timedelta(hours=1),
        unit="Percent", statistics=["Average"],
    )
    assert (metrics["metricName"], metrics["metricData"]) == ("CPUUtilization", []), (
        f"a window ending before the instance existed returned {metrics!r}"
    )

    _delete_instance(ls, standard)
    got = _refusal(lambda: ls.stop_gui_session(resourceName=standard))
    assert got == ("InvalidInputException", "Requested resource not found."), (
        f"StopGUISession on the deleted instance gave {got!r}"
    )
    got = _refusal(lambda: ls.get_instance_metric_data(
        instanceName=standard, metricName="CPUUtilization", period=300,
        startTime=created - datetime.timedelta(hours=2), endTime=created - datetime.timedelta(hours=1),
        unit="Percent", statistics=["Average"],
    ))
    _expect_refusal(got, "NotFoundException", "The Instance does not exist: sim2real-behav-std-", "",
                    "GetInstanceMetricData on the deleted instance")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
