"""multicast-session-start-outside-window-rejected."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "multicast-session-start-outside-window-rejected"
GROUP = "multicast-session"
SERVICES = ["iotwireless"]

WINDOW_MESSAGE = "start time should be between 3 minutes and 48 hours from now"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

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
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _status_becomes(iw, group_id: str, want: str, budget_s: float = 60.0) -> dict:
    """Read the group until its Status is ``want``; raise naming the last status seen."""
    deadline = time.monotonic() + budget_s
    while True:
        group = iw.get_multicast_group(Id=group_id)
        if group.get("Status") == want:
            return group
        if time.monotonic() > deadline:
            raise AssertionError(f"group status stayed {group.get('Status')!r}, never {want!r}")
        time.sleep(2)


def _session_becomes(iw, group_id: str, want: tuple, budget_s: float = 60.0) -> dict:
    """Read the session until (start, timeout, DlDr) is ``want``; raise naming the last read."""
    deadline = time.monotonic() + budget_s
    while True:
        stored = iw.get_multicast_group_session(Id=group_id)["LoRaWAN"]
        seen = (stored.get("SessionStartTime"), stored.get("SessionTimeout"), stored.get("DlDr"))
        if seen == want:
            return stored
        if time.monotonic() > deadline:
            raise AssertionError(f"the session reads {stored!r}, never start/timeout/DlDr {want!r}")
        time.sleep(2)


def _at(minutes: float) -> datetime.datetime:
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    return now + datetime.timedelta(minutes=minutes)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A multicast session must start 3 minutes to 48 hours ahead: earlier or later is refused and
    leaves the group Pending, a start inside the window schedules it, and a restart replaces it.
    """
    iw = ctx.client("iotwireless")
    group_id = iw.create_multicast_group(
        Name=ctx.unique_name("sim2real-behav-iotw-mcwin-"),
        LoRaWAN={"RfRegion": "US915", "DlClass": "ClassC"},
        Tags=[{"Key": "sim2real", "Value": "multicast-session-window"}],
    )["Id"]
    ctx.on_cleanup(
        _teardown(lambda: iw.delete_multicast_group(Id=group_id), "ResourceNotFoundException")
    )

    before = iw.get_multicast_group(Id=group_id)
    assert before.get("Status") == "Pending", f"a new group reads {before.get('Status')!r}"

    for label, minutes in (("one minute ahead", 1), ("49 hours ahead", 49 * 60)):
        session = {"DlDr": 8, "DlFreq": 923300000, "SessionStartTime": _at(minutes),
                   "SessionTimeout": 60}
        got = _refusal(lambda s=session: iw.start_multicast_group_session(Id=group_id, LoRaWAN=s))
        assert got == ("ValidationException", WINDOW_MESSAGE), (
            f"a session starting {label} was answered {got!r}"
        )
        after = iw.get_multicast_group(Id=group_id)
        assert after.get("Status") == "Pending", (
            f"after the refused start {label} the group reads {after.get('Status')!r}"
        )
        stored = iw.get_multicast_group_session(Id=group_id)["LoRaWAN"]
        assert stored.get("SessionStartTime") is None, (
            f"the refused start {label} stored a session start {stored.get('SessionStartTime')!r}"
        )

    first_start = _at(10)
    iw.start_multicast_group_session(
        Id=group_id,
        LoRaWAN={"DlDr": 8, "DlFreq": 923300000, "SessionStartTime": first_start,
                 "SessionTimeout": 60},
    )
    ctx.on_cleanup(
        _teardown(lambda: iw.cancel_multicast_group_session(Id=group_id),
                  "ResourceNotFoundException")
    )
    _status_becomes(iw, group_id, "Session_Waiting")
    _session_becomes(iw, group_id, (first_start, 60, 8))

    second_start = _at(20)
    iw.start_multicast_group_session(
        Id=group_id,
        LoRaWAN={"DlDr": 9, "DlFreq": 923300000, "SessionStartTime": second_start,
                 "SessionTimeout": 120},
    )
    _session_becomes(iw, group_id, (second_start, 120, 9))

    iw.cancel_multicast_group_session(Id=group_id)
    _status_becomes(iw, group_id, "Pending")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
