"""delete-stream-group-while-activating-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-stream-group-while-activating-rejected"
GROUP = "state"
SERVICES = ["gameliftstreams"]

_PENDING = ("ACTIVATING", "UPDATING_LOCATIONS")


def _code_and_message(fn) -> tuple[str, str]:
    """How ``fn`` was refused, its trailing per-request internal id dropped; success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "").partition(" (Internal ID: ")[0]
    raise AssertionError(f"DeleteStreamGroup was expected to be refused but answered {answer!r}")


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s``, cut to the time left less ``reserve_s`` but not below half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _until_out_of_pending(gls, arn: str, limit_s: float, cap_s=None) -> dict:
    """The stream group as GetStreamGroup reports it once activation has finished."""
    stop_at = time.monotonic() + limit_s
    delay = 2.0
    while True:
        seen = gls.get_stream_group(Identifier=arn)
        if seen["Status"] not in _PENDING:
            return seen
        if time.monotonic() > stop_at:
            if cap_s is not None and limit_s < cap_s:
                raise TimeoutError(
                    f"group remained {seen['Status']!r}: the run budget ended first; not graded"
                )
            raise AssertionError(f"group remained {seen['Status']!r} for over {limit_s:.0f}s")
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


def _not_found(fn) -> tuple[str, str]:
    """Code and message a call on the deleted group is refused with; success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "").partition(" (Internal ID: ")[0]
    raise AssertionError(f"a call on the deleted group was accepted: {answer!r}")


def _until_gone(gls, arn: str, limit_s: float, cap_s: float) -> tuple[str, str]:
    """The refusal GetStreamGroup answers once the deleted group no longer exists."""
    stop_at = time.monotonic() + limit_s
    delay = 2.0
    while True:
        try:
            seen = gls.get_stream_group(Identifier=arn)
        except ClientError as exc:
            err = exc.response["Error"]
            return err["Code"], err.get("Message", "").partition(" (Internal ID: ")[0]
        if time.monotonic() > stop_at:
            if limit_s < cap_s:
                raise TimeoutError(
                    f"deleted group still reads {seen['Status']!r}: the run budget ended first; "
                    "not graded"
                )
            raise AssertionError(f"deleted group still reads {seen['Status']!r} after {limit_s:.0f}s")
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)


def _remove_group(gls, arn: str) -> None:
    """Delete the group after activation ends; a group already deleting or gone is fine."""
    try:
        if _until_out_of_pending(gls, arn, 240.0)["Status"] == "DELETING":
            return
        gls.delete_stream_group(Identifier=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteStreamGroup on a group still ACTIVATING is refused with ValidationException and the
    group survives to ACTIVE, where the identical delete is accepted and the group is then gone.
    """
    gls = ctx.client("gameliftstreams")
    label = ctx.unique_name("sim2real-sg-del-")

    made = gls.create_stream_group(
        Description=label,
        StreamClass="gen4n_high",
        LocationConfigurations=[{"LocationName": ctx.region, "AlwaysOnCapacity": 0, "MaximumCapacity": 2}],
        Tags={"sim2real": CHECK},
    )
    group_arn = made["Arn"]
    ctx.on_cleanup(lambda a=group_arn: _remove_group(gls, a))
    arn_shape = rf"arn:aws:gameliftstreams:{re.escape(ctx.region)}:{ctx.account}:streamgroup/sg-[A-Za-z0-9]+"
    assert re.fullmatch(arn_shape, group_arn), (
        f"CreateStreamGroup answered an Arn of {len(group_arn)} characters not matching {arn_shape!r}"
    )
    assert made["Status"] in ("ACTIVATING", "ACTIVE"), (
        f"a new stream group reported {made['Status']!r} rather than ACTIVATING or ACTIVE"
    )

    # The refusal applies only while the group is activating; a group already ACTIVE is deletable.
    if gls.get_stream_group(Identifier=group_arn)["Status"] == "ACTIVATING":
        refusal = _code_and_message(lambda: gls.delete_stream_group(Identifier=group_arn))
        want = ("ValidationException", f"Stream group '{group_arn}' is in ACTIVATING status")
        assert refusal == want, f"delete during activation gave {refusal!r}, expected {want!r}"

    settled = _until_out_of_pending(gls, group_arn, _budget_s(ctx, 900.0, 120.0), 900.0)
    assert settled["Status"] == "ACTIVE", (
        f"after the refused delete the group settled as {settled['Status']!r} "
        f"({settled.get('StatusReason')!r}), expected 'ACTIVE'"
    )
    assert settled["Description"] == label, (
        f"the surviving group reads description {settled['Description']!r}, expected {label!r}"
    )

    gls.delete_stream_group(Identifier=group_arn)

    missing = ("ResourceNotFoundException", f"Resource '{group_arn}' does not exist")
    gone = _until_gone(gls, group_arn, _budget_s(ctx, 900.0, 60.0), 900.0)
    assert gone == missing, f"GetStreamGroup on the deleted group gave {gone!r}, expected {missing!r}"
    dead = _not_found(lambda: gls.update_stream_group(Identifier=group_arn, Description=label))
    assert dead == missing, f"UpdateStreamGroup on the deleted group gave {dead!r}, expected {missing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
