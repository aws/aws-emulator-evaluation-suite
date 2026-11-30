"""update-stream-group-capacity-not-tenancy-multiple-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-stream-group-capacity-not-tenancy-multiple-rejected"
GROUP = "capacity"
SERVICES = ["gameliftstreams"]

# A "high" stream class runs two streams per GPU, so capacity must be even.
_CLASS = "gen4n_high"
_IN_PROGRESS = ("ACTIVATING", "UPDATING_LOCATIONS")


def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


def _rejection(fn) -> tuple[str, str]:
    """Code and message of the refusal, without any trailing internal id; success raises."""
    try:
        reply = fn()
    except ClientError as exc:
        body = exc.response["Error"]
        return body["Code"], body.get("Message", "").partition(" (Internal ID: ")[0]
    raise AssertionError(f"the capacity update was accepted: {reply!r}")


def _settle(gls, arn: str, allowance_s: float) -> dict:
    """GetStreamGroup after the group and its locations stop changing."""
    give_up = time.monotonic() + allowance_s
    nap = 2.0
    while True:
        view = gls.get_stream_group(Identifier=arn)
        busy = view["Status"] in _IN_PROGRESS or any(
            loc["Status"] == "ACTIVATING" for loc in view.get("LocationStates", [])
        )
        if not busy:
            return view
        if time.monotonic() > give_up:
            raise AssertionError(f"group still {view['Status']!r} after {allowance_s:.0f}s")
        time.sleep(nap)
        nap = min(nap * 1.5, 15.0)


def _home(view: dict, region: str) -> dict:
    """The LocationState for ``region``; exactly one must exist."""
    found = [loc for loc in view["LocationStates"] if loc["LocationName"] == region]
    assert len(found) == 1, f"expected one location state for {region!r}, got {view['LocationStates']!r}"
    return found[0]


def _drop(gls, arn: str) -> None:
    """Delete the group once it has settled; a missing group is already clean."""
    try:
        _settle(gls, arn, 240.0)
        gls.delete_stream_group(Identifier=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """On an ACTIVE two-tenant stream group with no capacity, the odd MaximumCapacity values 1 and 3
    are refused and leave the location at 0, while their even neighbour 2 is accepted and read back.
    """
    gls = ctx.client("gameliftstreams")
    group = gls.create_stream_group(
        Description=ctx.unique_name("sim2real-sg-cap-"),
        StreamClass=_CLASS,
        LocationConfigurations=[{"LocationName": ctx.region, "AlwaysOnCapacity": 0, "MaximumCapacity": 0}],
        Tags={"sim2real": CHECK},
    )
    arn = group["Arn"]
    ctx.on_cleanup(lambda a=arn: _drop(gls, a))
    shape = rf"arn:aws:gameliftstreams:{re.escape(ctx.region)}:{ctx.account}:streamgroup/sg-[A-Za-z0-9]+"
    assert re.fullmatch(shape, arn), f"the new group's Arn is not of the form {shape!r}"

    ready = _settle(gls, arn, min(900.0, _wait_budget(ctx, 120.0)))
    assert ready["Status"] == "ACTIVE", (
        f"group settled as {ready['Status']!r} ({ready.get('StatusReason')!r}), expected ACTIVE"
    )
    assert _home(ready, ctx.region)["MaximumCapacity"] == 0, (
        f"new group location reads {_home(ready, ctx.region)!r}, expected MaximumCapacity 0"
    )

    want = (
        "ValidationException",
        f"Capacity values for location '{ctx.region}' must be multiples of 2",
    )
    for odd_value in (1, 3):
        odd = [{"LocationName": ctx.region, "AlwaysOnCapacity": 0, "MaximumCapacity": odd_value}]
        got = _rejection(lambda o=odd: gls.update_stream_group(Identifier=arn, LocationConfigurations=o))
        assert got == want, (
            f"MaximumCapacity {odd_value} on {_CLASS} was refused with {got!r}, expected {want!r}"
        )

    unchanged = _home(_settle(gls, arn, 300.0), ctx.region)
    assert unchanged["MaximumCapacity"] == 0, (
        f"after the refused update the location reads MaximumCapacity {unchanged['MaximumCapacity']!r}"
    )

    even = [{"LocationName": ctx.region, "AlwaysOnCapacity": 0, "MaximumCapacity": 2}]
    answer = gls.update_stream_group(Identifier=arn, LocationConfigurations=even)
    assert _home(answer, ctx.region)["MaximumCapacity"] == 2, (
        f"UpdateStreamGroup answered location {_home(answer, ctx.region)!r}, expected MaximumCapacity 2"
    )
    later = _home(_settle(gls, arn, 300.0), ctx.region)
    assert later["MaximumCapacity"] == 2, (
        f"GetStreamGroup after the accepted update reads MaximumCapacity {later['MaximumCapacity']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
