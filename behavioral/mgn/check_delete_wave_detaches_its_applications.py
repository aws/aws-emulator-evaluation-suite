"""delete-wave-detaches-its-applications."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-wave-detaches-its-applications"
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


def _poll(read, want, what, budget_s=60.0):
    """``read()`` repeated until ``want`` accepts it; raises naming ``what`` and the last answer."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if want(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last answer {got!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control", "requires:mgn-initialized")
def run(ctx) -> None:
    """Deleting a wave that holds an application succeeds and detaches it: the application survives
    with no waveID, the wave answers not-found, and the application joins another wave normally.
    """
    mgn = ctx.client("mgn")

    def new_wave(label):
        wid = mgn.create_wave(
            name=ctx.unique_name(f"sim2real-mgn-delw-{label}-"), tags={"sim2real": CHECK}
        )["waveID"]
        assert _WAVE_ID.fullmatch(wid), f"CreateWave returned a waveID outside the model pattern: {wid!r}"
        ctx.on_cleanup(_teardown(lambda w=wid: mgn.delete_wave(waveID=w), "ResourceNotFoundException"))
        return wid

    first = new_wave("a")
    second = new_wave("b")
    app_id = mgn.create_application(
        name=ctx.unique_name("sim2real-mgn-delw-app-"), tags={"sim2real": CHECK}
    )["applicationID"]
    assert _APP_ID.fullmatch(app_id), f"CreateApplication returned an applicationID outside the model pattern: {app_id!r}"
    ctx.on_cleanup(
        _teardown(lambda a=app_id: mgn.delete_application(applicationID=a), "ResourceNotFoundException")
    )

    def app():
        items = mgn.list_applications(filters={"applicationIDs": [app_id]})["items"]
        assert len(items) == 1, f"ListApplications by id must return the one application, got {items!r}"
        return items[0]

    mgn.associate_applications(waveID=first, applicationIDs=[app_id])
    _poll(app, lambda a: a.get("waveID") == first, f"the application in wave {first!r}")
    in_first = _poll(
        lambda: mgn.list_applications(filters={"waveIDs": [first]})["items"],
        lambda items: len(items) == 1,
        "ListApplications by the first wave returning one application",
    )
    assert in_first[0]["applicationID"] == app_id, f"the first wave lists {in_first!r}"

    mgn.delete_wave(waveID=first)
    _poll(
        lambda: mgn.list_waves(filters={"waveIDs": [first]})["items"],
        lambda items: items == [],
        "ListWaves no longer returning the deleted wave",
    )
    detached = _poll(app, lambda a: "waveID" not in a, "the application losing its waveID")
    assert detached["isArchived"] is False, f"the detached application must stay active, got {detached!r}"
    leftover = mgn.list_applications(filters={"waveIDs": [first]})["items"]
    assert leftover == [], f"no application may still list under the deleted wave, got {leftover!r}"

    code, message = _refusal(lambda: mgn.update_wave(waveID=first, description="after delete"))
    assert code == "ResourceNotFoundException", f"updating the deleted wave answered {code!r}: {message!r}"
    assert message.startswith("Wave with Id: '") and message.endswith("' was not found") and first in message, (
        f"updating the deleted wave must be refused naming the wave, got {message!r}"
    )

    mgn.associate_applications(waveID=second, applicationIDs=[app_id])
    moved = _poll(app, lambda a: a.get("waveID") == second, f"the application in wave {second!r}")
    assert moved["applicationID"] == app_id, f"the reassociated application read back as {moved!r}"
    counted = _poll(
        lambda: mgn.list_waves(filters={"waveIDs": [second]})["items"],
        lambda items: len(items) == 1 and items[0]["waveAggregatedStatus"].get("totalApplications") == 1,
        "the second wave counting one application",
    )
    assert counted[0]["waveID"] == second, f"ListWaves returned {counted!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
