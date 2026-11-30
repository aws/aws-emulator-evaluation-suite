"""gui-session-on-standard-instance-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gui-session-on-standard-instance-rejected"
GROUP = "gui-session"
SERVICES = ["lightsail"]

_GUI_OPERATIONS = {"StartGUISession", "StopGUISession"}


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"expected a refusal, the call was accepted: {answer!r}")


def _budget_s(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(0.0, min(want, max(left - 60.0, left / 2)))


def _poll(read, done, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _delete_instance_and_wait(ls, name: str) -> None:
    try:
        ls.delete_instance(instanceName=name, forceDeleteAddOns=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    for attempt in range(10):
        try:
            ls.get_instance(instanceName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError(f"instance {name!r} still readable after its delete")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A standard Linux instance refuses starting, stopping and opening a GUI session as a whole call,
    names itself as not a Lightsail for Research resource, and records no GUI operation for it.

    Reference: https://docs.aws.amazon.com/lightsail/2016-11-28/api-reference/API_StartGUISession.html
    """
    ls = ctx.client("lightsail")
    regions = ls.get_regions(includeAvailabilityZones=True)["regions"]
    zones = sorted(
        z["zoneName"]
        for r in regions
        if r["name"] == ctx.region
        for z in r.get("availabilityZones", [])
        if z.get("state") == "available"
    )
    assert zones, f"no available zone listed for {ctx.region!r}: {regions!r}"

    name = ctx.unique_name("sim2real-lsgui-")
    created = ls.create_instances(
        instanceNames=[name],
        availabilityZone=zones[0],
        blueprintId="amazon_linux_2023",
        bundleId="nano_3_0",
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(lambda n=name: _delete_instance_and_wait(ls, n))
    assert [o["resourceName"] for o in created["operations"]] == [name], (
        f"CreateInstances answered operations for {created['operations']!r}, expected one for the instance"
    )

    _poll(
        lambda: ls.get_instance(instanceName=name)["instance"]["state"]["name"],
        lambda s: s == "running",
        _budget_s(ctx, 600.0),
        "instance state 'running'",
    )

    # Positive control: an accepted call on the same instance answers with its operation record.
    tagged = ls.tag_resource(resourceName=name, tags=[{"key": "sim2real-gui", "value": "control"}])
    kinds = [(o["operationType"], o["resourceName"]) for o in tagged["operations"]]
    assert kinds == [("TagResource", name)], f"TagResource answered operations {kinds!r}"
    instance = ls.get_instance(instanceName=name)["instance"]
    tag_map = {t["key"]: t.get("value") for t in instance.get("tags", [])}
    assert tag_map.get("sim2real-gui") == "control", f"instance tags after TagResource: {tag_map!r}"

    for label, call in (
        ("StartGUISession", lambda: ls.start_gui_session(resourceName=name)),
        ("StopGUISession", lambda: ls.stop_gui_session(resourceName=name)),
        ("CreateGUISessionAccessDetails", lambda: ls.create_gui_session_access_details(resourceName=name)),
    ):
        code, message = _refusal(call)
        assert code == "InvalidInputException", f"{label} on a standard instance gave code {code!r}"
        assert message.replace(name, "<name>") == "<name> isn't a Lightsail for Research resource.", (
            f"{label} on a standard instance gave message {message!r}"
        )

    # The tag operation shows up in the instance's history; the refused GUI calls never do.
    history = _poll(
        lambda: [o["operationType"] for o in ls.get_operations_for_resource(resourceName=name)["operations"]],
        lambda types: "TagResource" in types,
        _budget_s(ctx, 120.0),
        "TagResource in the instance's operation history",
    )
    gui = sorted(set(history) & _GUI_OPERATIONS)
    assert gui == [], f"refused GUI calls left operations {gui!r} in the history {history!r}"
    state = ls.get_instance(instanceName=name)["instance"]["state"]["name"]
    assert state == "running", f"instance state after the refusals is {state!r}, expected 'running'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
