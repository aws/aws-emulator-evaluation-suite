"""update-application-on-terminated-application-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-application-on-terminated-application-rejected"
GROUP = "application-lifecycle"
SERVICES = ["emr-serverless"]

_LABEL = "emr-7.9.0"
_FIRST = {"cpu": "8 vCPU", "memory": "32 GB"}
_SECOND = {"cpu": "12 vCPU", "memory": "48 GB"}


def _state(emrs, app_id: str) -> str:
    return emrs.get_application(applicationId=app_id)["application"]["state"]


def _settle(read, done, budget_s: float):
    """Re-read every 2 s until ``done(value)``; raise with the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"condition not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the update was accepted on a deleted application: {answer!r}")


def _retire(emrs, app_id: str) -> None:
    """Delete the application unless it already reads TERMINATED; a failed delete raises."""
    try:
        state = _state(emrs, app_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if state != "TERMINATED":
        emrs.delete_application(applicationId=app_id)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """UpdateApplication changes a CREATED application's maximum capacity, but once the application
    is deleted and reads TERMINATED the same kind of update is refused and its capacity is frozen.

    Reference: https://docs.aws.amazon.com/emr/latest/EMR-Serverless-UserGuide/applications.html
    """
    emrs = ctx.client("emr-serverless")
    name = ctx.unique_name("sim2real-emrs-upd-")

    app_id = emrs.create_application(
        name=name, releaseLabel=_LABEL, type="SPARK", maximumCapacity=dict(_FIRST),
        autoStartConfiguration={"enabled": False}, tags={"sim2real": name},
    )["applicationId"]
    ctx.on_cleanup(lambda aid=app_id: _retire(emrs, aid))
    assert re.fullmatch(r"[0-9a-z]{1,64}", app_id), f"applicationId {app_id!r} off its model pattern"

    budget = ctx.time_left()
    budget = 240.0 if budget is None else max(30.0, min(240.0, budget - 60.0))
    _settle(lambda: _state(emrs, app_id), lambda s: s == "CREATED", budget)

    # Positive control: the same update shape is accepted while the application is CREATED.
    emrs.update_application(applicationId=app_id, maximumCapacity=dict(_SECOND))
    cap = emrs.get_application(applicationId=app_id)["application"]["maximumCapacity"]
    assert {k: cap.get(k) for k in _SECOND} == _SECOND, (
        f"maximumCapacity after the accepted update reads {cap!r}, expected {_SECOND!r}"
    )

    emrs.delete_application(applicationId=app_id)
    _settle(lambda: _state(emrs, app_id), lambda s: s == "TERMINATED", budget)

    code, message = _refused(
        lambda: emrs.update_application(applicationId=app_id, maximumCapacity=dict(_FIRST))
    )
    # The two updatable statuses are named in no fixed order, so their order is read from the answer.
    listed = re.search(r"\[([A-Z]+), ([A-Z]+)\]", message)
    allowed = listed.group(0) if listed else ""
    assert listed and {listed.group(1), listed.group(2)} == {"STOPPED", "CREATED"}, (
        f"refusal names updatable statuses {allowed!r}, expected STOPPED and CREATED: {message!r}"
    )
    want = (
        "ValidationException",
        f"Application {app_id} must be in one of the statuses to be updated: {allowed}. "
        "Current status: TERMINATED",
    )
    assert (code, message) == want, f"update of a TERMINATED application answered {(code, message)!r}"

    after = emrs.get_application(applicationId=app_id)["application"]
    assert after["state"] == "TERMINATED", f"state after the refused update is {after['state']!r}"
    frozen = after["maximumCapacity"]
    assert {k: frozen.get(k) for k in _SECOND} == _SECOND, (
        f"maximumCapacity changed after a refused update: {frozen!r}, expected {_SECOND!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
