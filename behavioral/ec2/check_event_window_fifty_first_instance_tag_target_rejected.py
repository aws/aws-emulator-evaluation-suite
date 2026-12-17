"""event-window-fifty-first-instance-tag-target-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-window-fifty-first-instance-tag-target-rejected"
GROUP = "event-windows"
SERVICES = ["ec2"]

# A batch larger than any per-window tag limit, so its refusal names the limit in force.
_PROBE = 100
_WINDOW_GONE = "InvalidInstanceEventWindowIDNotFound"
_LIMIT_STATED = re.compile(r"You can only attach ([1-9][0-9]*) unique Instance Tag")


def _over_cap(cap: int) -> tuple[str, str]:
    """The refusal of a tag association that would take a window past ``cap`` tag targets."""
    return ("InstanceEventWindowAssociationLimitExceeded",
            f"You can only attach {cap} unique Instance Tag associations on an "
            "Instance Event Window.")


def _code_and_message(fn) -> tuple[str, str]:
    """What AWS refuses ``fn`` with; an accepted call raises with its response."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"AWS was expected to refuse the association but answered {reply!r}")


def _delete_quietly_if_gone(undo, *gone: str):
    """Teardown that treats only ``gone`` codes as already-deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _tag_targets(ec2, window_id: str):
    """The window's tag targets once it is active, else None."""
    window = ec2.describe_instance_event_windows(
        InstanceEventWindowIds=[window_id])["InstanceEventWindows"][0]
    if window["State"] != "active":
        return None
    return {(t["Key"], t["Value"]) for t in window["AssociationTarget"].get("Tags", [])}


def _until(ctx, read, ok, what: str, budget_s: float = 120.0):
    left = ctx.time_left()
    cap = budget_s if left is None else max(5.0, min(budget_s, left - 30.0))
    deadline = time.monotonic() + cap
    while True:
        value = read()
        if value is not None and ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not seen within {cap:.0f}s, last read {value!r}")
        time.sleep(2.0)


def _limit_named(got: tuple[str, str]) -> int:
    """The tag limit an over-limit refusal states, the refusal asserted in full."""
    match = _LIMIT_STATED.match(got[1])
    assert match, f"expected the over-limit refusal naming its limit; got {got!r}"
    cap = int(match.group(1))
    assert got == _over_cap(cap), f"the over-limit refusal must read {_over_cap(cap)!r}; got {got!r}"
    return cap


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An event window holds a fixed number of instance tag targets, the one its over-limit
    refusal names: a larger batch is refused whole, exactly that many are accepted, and one more
    after that is refused with the held targets left intact.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-evw-cap-")
    window_id = ec2.create_instance_event_window(
        Name=name,
        TimeRanges=[{"StartWeekDay": "monday", "StartHour": 0,
                     "EndWeekDay": "monday", "EndHour": 5}],
        TagSpecifications=[{"ResourceType": "instance-event-window",
                            "Tags": [{"Key": "sim2real", "Value": name}]}],
    )["InstanceEventWindow"]["InstanceEventWindowId"]
    assert re.fullmatch(r"iew-[0-9a-f]{17}", str(window_id)), (
        f"an event window id is iew- followed by 17 hex digits; got {window_id!r}")
    ctx.on_cleanup(_delete_quietly_if_gone(
        lambda w=window_id: ec2.delete_instance_event_window(
            InstanceEventWindowId=w, ForceDelete=True),
        _WINDOW_GONE))

    label = ctx.unique_name("sim2real-tier-")
    batch = [{"Key": f"sim2real-role-{n:03d}", "Value": label} for n in range(_PROBE)]

    refusal = _code_and_message(lambda: ec2.associate_instance_event_window(
        InstanceEventWindowId=window_id, AssociationTarget={"InstanceTags": batch}))
    cap = _limit_named(refusal)
    assert cap < len(batch), (
        f"a batch of {len(batch)} tags was refused under a stated limit of {cap}")
    empty = _until(ctx, lambda: _tag_targets(ec2, window_id), lambda s: True,
                   f"event window {name} to be active")
    assert empty == set(), f"the refused call must associate none of its tags; found {sorted(empty)!r}"

    at_cap = batch[:cap]
    want = {(t["Key"], t["Value"]) for t in at_cap}
    ec2.associate_instance_event_window(
        InstanceEventWindowId=window_id, AssociationTarget={"InstanceTags": at_cap})
    held = _until(ctx, lambda: _tag_targets(ec2, window_id), lambda s: len(s) == cap,
                  f"event window {name} to hold {cap} tag targets")
    assert held == want, (
        f"the window must hold exactly the {cap} tags sent; missing "
        f"{sorted(want - held)!r}, extra {sorted(held - want)!r}")

    extra = batch[cap]
    got = _code_and_message(lambda: ec2.associate_instance_event_window(
        InstanceEventWindowId=window_id, AssociationTarget={"InstanceTags": [extra]}))
    assert got == _over_cap(cap), (
        f"adding a tag to a window already at its limit returned {got!r}")
    still = _until(ctx, lambda: _tag_targets(ec2, window_id), lambda s: True,
                   f"event window {name} to read back as active")
    assert still == want, (
        f"the refused addition must leave the {cap} targets unchanged; now {len(still)} "
        f"targets, extra present: {(extra['Key'], extra['Value']) in still!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
