"""archive-wave-with-active-application-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "archive-wave-with-active-application-rejected"
GROUP = "state"
SERVICES = ["mgn"]

_WAVE_ID = re.compile(r"wave-[0-9a-zA-Z]{17}")
_APP_ID = re.compile(r"app-[0-9a-zA-Z]{17}")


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


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a success fails the check, naming the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but it succeeded: {answer!r}")


def _wave_until(mgn, wave_id, want, budget_s=60.0):
    """The wave as ListWaves reports it, read until ``want(wave)`` holds."""
    deadline = time.monotonic() + budget_s
    while True:
        items = mgn.list_waves(filters={"waveIDs": [wave_id]})["items"]
        if len(items) == 1 and want(items[0]):
            return items[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"ListWaves never reported the expected wave state: {items!r}")
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "requires:mgn-initialized")
def run(ctx) -> None:
    """A wave holding an active application cannot be archived (ConflictException) and stays live;
    once it is disassociated the same ArchiveWave succeeds, the archived wave refuses actions, and
    after UnarchiveWave a second disassociation is refused because the pairing no longer exists.
    """
    mgn = ctx.client("mgn")

    wave_id = mgn.create_wave(
        name=ctx.unique_name("sim2real-mgn-arcw-wave-"), tags={"sim2real": CHECK}
    )["waveID"]
    assert _WAVE_ID.fullmatch(wave_id), f"CreateWave returned a waveID outside the model pattern: {wave_id!r}"
    ctx.on_cleanup(
        _teardown(lambda w=wave_id: mgn.delete_wave(waveID=w), "ResourceNotFoundException")
    )
    app_id = mgn.create_application(
        name=ctx.unique_name("sim2real-mgn-arcw-app-"), tags={"sim2real": CHECK}
    )["applicationID"]
    assert _APP_ID.fullmatch(app_id), f"CreateApplication returned an applicationID outside the model pattern: {app_id!r}"
    ctx.on_cleanup(
        _teardown(lambda a=app_id: mgn.delete_application(applicationID=a), "ResourceNotFoundException")
    )

    mgn.associate_applications(waveID=wave_id, applicationIDs=[app_id])
    _wave_until(mgn, wave_id, lambda w: w["waveAggregatedStatus"].get("totalApplications") == 1)

    code, message = _refusal(lambda: mgn.archive_wave(waveID=wave_id))
    assert code == "ConflictException", f"archiving a wave with an active application answered {code!r}: {message!r}"
    assert (
        message.startswith("Cannot archive wave ")
        and message.endswith(". A wave cannot be archived if it has active applications.")
        and wave_id in message
    ), f"the archive refusal must name the wave and its active applications, got {message!r}"

    live = mgn.list_waves(filters={"waveIDs": [wave_id], "isArchived": False})["items"]
    assert [w["waveID"] for w in live] == [wave_id], (
        f"the refused archive must leave the wave listed as not archived, got {live!r}"
    )

    mgn.disassociate_applications(waveID=wave_id, applicationIDs=[app_id])
    _wave_until(mgn, wave_id, lambda w: w["waveAggregatedStatus"].get("totalApplications", 0) == 0)

    archived = mgn.archive_wave(waveID=wave_id)
    assert archived["isArchived"] is True, f"ArchiveWave must answer isArchived true, got {archived!r}"
    seen = _wave_until(mgn, wave_id, lambda w: w["isArchived"] is True)
    assert seen["name"] == archived["name"], f"the archived wave read back as {seen!r}"
    still_live = mgn.list_waves(filters={"waveIDs": [wave_id], "isArchived": False})["items"]
    assert still_live == [], f"an archived wave must not list under isArchived false, got {still_live!r}"

    got = _refusal(lambda: mgn.disassociate_applications(waveID=wave_id, applicationIDs=[app_id]))
    expected = ("ConflictException", "Cannot perform actions on an archived wave")
    assert got == expected, f"disassociating from an archived wave: expected {expected!r}, got {got!r}"

    restored = mgn.unarchive_wave(waveID=wave_id)
    assert restored["isArchived"] is False, f"UnarchiveWave must answer isArchived false, got {restored!r}"
    _wave_until(mgn, wave_id, lambda w: w["isArchived"] is False)

    code, message = _refusal(lambda: mgn.disassociate_applications(waveID=wave_id, applicationIDs=[app_id]))
    assert code == "ConflictException", f"a second disassociation answered {code!r}: {message!r}"
    assert (
        message.startswith("Application ")
        and message.endswith(".")
        and " is not associated with wave " in message
        and app_id in message
        and wave_id in message
    ), f"the second disassociation must be refused naming the application and the wave, got {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
