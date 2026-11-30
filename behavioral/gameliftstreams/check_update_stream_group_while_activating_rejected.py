"""update-stream-group-while-activating-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-stream-group-while-activating-rejected"
GROUP = "state"
SERVICES = ["gameliftstreams"]

_STREAM_CLASS = "gen4n_high"
_SETTLING = ("ACTIVATING", "UPDATING_LOCATIONS")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with, minus the per-request internal id suffix.

    An unexpected success raises.
    """
    try:
        result = fn()
    except ClientError as exc:
        message = exc.response["Error"].get("Message", "")
        return exc.response["Error"]["Code"], message.partition(" (Internal ID: ")[0]
    raise AssertionError(f"expected the update to be refused, but it succeeded: {result!r}")


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s``, cut to the time left less ``reserve_s`` but not below half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _wait_settled(gls, arn: str, budget_s: float, cap_s=None) -> dict:
    """GetStreamGroup once the group has left its provisioning states."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        group = gls.get_stream_group(Identifier=arn)
        if group["Status"] not in _SETTLING:
            return group
        if time.monotonic() > deadline:
            if cap_s is not None and budget_s < cap_s:
                raise TimeoutError(
                    f"stream group still {group['Status']!r}: the run budget ended first; "
                    "not graded"
                )
            raise AssertionError(f"stream group still {group['Status']!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _delete_when_settled(gls, arn: str) -> None:
    """DeleteStreamGroup, which AWS refuses while the group is still activating."""
    try:
        _wait_settled(gls, arn, 240.0)
        gls.delete_stream_group(Identifier=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateStreamGroup is refused with ValidationException while the group is ACTIVATING, leaves
    its description untouched, and the identical update succeeds once the group is ACTIVE.
    """
    gls = ctx.client("gameliftstreams")
    original = ctx.unique_name("sim2real-sg-orig-")
    renamed = ctx.unique_name("sim2real-sg-next-")

    created = gls.create_stream_group(
        Description=original,
        StreamClass=_STREAM_CLASS,
        LocationConfigurations=[{"LocationName": ctx.region, "AlwaysOnCapacity": 0, "MaximumCapacity": 2}],
        Tags={"sim2real": CHECK},
    )
    sg_arn = created["Arn"]
    ctx.on_cleanup(lambda a=sg_arn: _delete_when_settled(gls, a))
    pattern = rf"arn:aws:gameliftstreams:{re.escape(ctx.region)}:{ctx.account}:streamgroup/sg-[A-Za-z0-9]+"
    assert re.fullmatch(pattern, sg_arn), f"CreateStreamGroup Arn does not match {pattern!r}"
    assert created["Status"] in ("ACTIVATING", "ACTIVE"), (
        f"CreateStreamGroup answered status {created['Status']!r}, expected ACTIVATING or ACTIVE"
    )

    # The refusal applies only while the group is activating; a group already ACTIVE is not refused.
    if gls.get_stream_group(Identifier=sg_arn)["Status"] == "ACTIVATING":
        got = _refusal(lambda: gls.update_stream_group(Identifier=sg_arn, Description=renamed))
        expected = ("ValidationException", f"Stream group '{sg_arn}' is in ACTIVATING status")
        assert got == expected, f"update during activation was refused with {got!r}, expected {expected!r}"

    active = _wait_settled(gls, sg_arn, _budget_s(ctx, 900.0, 120.0), 900.0)
    assert active["Status"] == "ACTIVE", (
        f"stream group settled in {active['Status']!r} ({active.get('StatusReason')!r}), expected ACTIVE"
    )
    assert active["Description"] == original, (
        f"refused update still changed the description to {active['Description']!r}"
    )

    updated = gls.update_stream_group(Identifier=sg_arn, Description=renamed)
    assert updated["Description"] == renamed, (
        f"UpdateStreamGroup on an ACTIVE group answered description {updated['Description']!r}"
    )
    reread = gls.get_stream_group(Identifier=sg_arn)
    assert reread["Description"] == renamed, (
        f"GetStreamGroup after the accepted update reads description {reread['Description']!r}"
    )
    assert reread["StreamClass"] == _STREAM_CLASS, (
        f"stream class changed to {reread['StreamClass']!r} by a description update"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
