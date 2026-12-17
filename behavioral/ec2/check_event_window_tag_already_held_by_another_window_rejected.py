"""event-window-tag-already-held-by-another-window-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-window-tag-already-held-by-another-window-rejected"
GROUP = "event-windows"
SERVICES = ["ec2"]

_WINDOW_GONE = "InvalidInstanceEventWindowIDNotFound"


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; raises when AWS accepts the call instead."""
    try:
        accepted = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call was accepted: {accepted!r}")


def _remove(undo, *gone: str):
    """A teardown in which only the ``gone`` codes count as done; anything else raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _new_window(ctx, ec2, label: str) -> str:
    name = ctx.unique_name(f"sim2real-evw-{label}-")
    made = ec2.create_instance_event_window(
        Name=name,
        TimeRanges=[{"StartWeekDay": "wednesday", "StartHour": 3,
                     "EndWeekDay": "wednesday", "EndHour": 9}],
        TagSpecifications=[{"ResourceType": "instance-event-window",
                            "Tags": [{"Key": "sim2real", "Value": name}]}],
    )["InstanceEventWindow"]["InstanceEventWindowId"]
    assert re.fullmatch(r"iew-[0-9a-f]{17}", str(made)), (
        f"an event window id is iew- followed by 17 hex digits; got {made!r}")
    ctx.on_cleanup(_remove(
        lambda w=made: ec2.delete_instance_event_window(InstanceEventWindowId=w, ForceDelete=True),
        _WINDOW_GONE))
    return made


def _targets(ec2, window_id: str) -> list:
    window = ec2.describe_instance_event_windows(
        InstanceEventWindowIds=[window_id])["InstanceEventWindows"][0]
    return window["AssociationTarget"].get("Tags", []) if window["State"] == "active" else None


def _await(ctx, read, ok, what: str, budget_s: float = 120.0):
    left = ctx.time_left()
    cap = budget_s if left is None else max(5.0, min(budget_s, left - 30.0))
    deadline = time.monotonic() + cap
    while True:
        value = read()
        if value is not None and ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {cap:.0f}s waiting for {what}; last {value!r}")
        time.sleep(2.0)


def _key(tag: dict) -> tuple:
    return tag["Key"], tag["Value"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An instance tag can target only one event window: a second window is refused it while the
    first holds it, keeps no trace of it, and accepts it once the first window lets it go.
    """
    ec2 = ctx.client("ec2")
    holder = _new_window(ctx, ec2, "holder")
    other = _new_window(ctx, ec2, "other")
    assert holder != other, "two event windows created in turn must get distinct ids"

    shared = {"Key": "sim2real-maint", "Value": ctx.unique_name("sim2real-fleet-")}
    sibling = {"Key": "sim2real-maint", "Value": ctx.unique_name("sim2real-fleet-")}

    ec2.associate_instance_event_window(
        InstanceEventWindowId=holder, AssociationTarget={"InstanceTags": [shared]})
    held = _await(ctx, lambda: _targets(ec2, holder), lambda t: t == [shared],
                  "the first window to hold the shared tag")
    assert held == [shared], f"the first window should hold only the shared tag; got {held!r}"

    got = _refused(lambda: ec2.associate_instance_event_window(
        InstanceEventWindowId=other, AssociationTarget={"InstanceTags": [shared]}))
    expected = ("InstanceTagAlreadyHasInstanceEventWindow",
                f"Instance Tags [{shared['Key']}={shared['Value']}] are already associated "
                "with another Event Window.")
    assert got == expected, f"associating a tag another window holds returned {got!r}"

    # Legal neighbour: the same key with a value no window holds is accepted by the second window.
    ec2.associate_instance_event_window(
        InstanceEventWindowId=other, AssociationTarget={"InstanceTags": [sibling]})
    other_tags = _await(ctx, lambda: _targets(ec2, other), lambda t: bool(t),
                        "the second window to show its own tag")
    assert [_key(t) for t in other_tags] == [_key(sibling)], (
        f"the second window must hold its own tag and not the refused one; got {other_tags!r}")
    holder_tags = _await(ctx, lambda: _targets(ec2, holder), lambda t: True,
                         "the first window to read back as active")
    assert holder_tags == [shared], (
        f"the refused call must leave the first window's target alone; it holds {holder_tags!r}")

    ec2.disassociate_instance_event_window(
        InstanceEventWindowId=holder, AssociationTarget={"InstanceTags": [shared]})
    _await(ctx, lambda: _targets(ec2, holder), lambda t: t == [],
           "the first window to release the shared tag")

    ec2.associate_instance_event_window(
        InstanceEventWindowId=other, AssociationTarget={"InstanceTags": [shared]})
    final = _await(ctx, lambda: _targets(ec2, other), lambda t: len(t) == 2,
                   "the second window to hold both tags")
    assert sorted(_key(t) for t in final) == sorted([_key(shared), _key(sibling)]), (
        f"once released, the shared tag must be accepted by the second window; it holds {final!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
