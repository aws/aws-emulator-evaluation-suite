"""schedule-group-name-past-schema-max-length-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "schedule-group-name-past-schema-max-length-rejected"
GROUP = "desired-state-validation"
SERVICES = ["cloudcontrol"]

SCHEDULE_GROUP = "AWS::Scheduler::ScheduleGroup"
NAME_MAX = 64
_TERMINAL = {"SUCCESS", "FAILED", "CANCEL_COMPLETE"}


def _await_request(ctx, cc, token: str, ceiling_s: float = 120.0) -> dict:
    """Poll one resource request to a terminal OperationStatus, raising when the deadline passes."""
    left = ctx.time_left()
    cap = ceiling_s if left is None else max(5.0, min(ceiling_s, left - 30.0))
    stop = time.monotonic() + cap
    while True:
        progress = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if progress["OperationStatus"] in _TERMINAL:
            return progress
        if time.monotonic() > stop:
            raise AssertionError(f"request still {progress['OperationStatus']!r} after {cap:.0f}s")
        time.sleep(2)


def _remove_group(ctx, cc, name: str):
    """Cleanup deleting the schedule group through Cloud Control; any outcome but gone raises."""

    def undo() -> None:
        try:
            token = cc.delete_resource(TypeName=SCHEDULE_GROUP, Identifier=name)[
                "ProgressEvent"]["RequestToken"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        outcome = _await_request(ctx, cc, token, ceiling_s=50.0)
        if outcome["OperationStatus"] != "SUCCESS" and outcome.get("ErrorCode") != "NotFound":
            raise AssertionError(f"schedule group delete ended as {outcome!r}")

    return undo


def _refused(fn) -> tuple[str, str]:
    """(Code, Message) of a call expected to be refused; an accepted call raises with its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted although it should be refused: {answer!r}")


def _listed_names(ctx, cc, wanted: str) -> set[str]:
    """Every listed schedule group identifier, read until ``wanted`` is among them."""
    left = ctx.time_left()
    cap = 60.0 if left is None else max(5.0, min(60.0, left - 30.0))
    stop = time.monotonic() + cap
    while True:
        pages = cc.get_paginator("list_resources").paginate(TypeName=SCHEDULE_GROUP)
        names = {d["Identifier"] for page in pages for d in page["ResourceDescriptions"]}
        if wanted in names:
            return names
        if time.monotonic() > stop:
            raise AssertionError(f"the accepted group never listed in {cap:.0f}s")
        time.sleep(2)


def _padded(stem: str, size: int, filler: str) -> str:
    assert len(stem) < size - 8, f"name stem is {len(stem)} characters, too long to pad to {size}"
    return stem + filler * (size - len(stem))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A schedule group Name one character past the schema's maxLength of 64 is refused with
    ValidationException before any handler runs and no group exists; a 64-character Name creates.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-operations-create.html
    """
    cc = ctx.client("cloudcontrol")
    stem = ctx.unique_name("sim2real-ccsg-")
    at_limit = _padded(stem, NAME_MAX, "a")
    past_limit = _padded(stem, NAME_MAX + 1, "b")
    tagging = [{"Key": "sim2real", "Value": CHECK}]

    code, message = _refused(lambda: cc.create_resource(
        TypeName=SCHEDULE_GROUP,
        DesiredState=json.dumps({"Name": past_limit, "Tags": tagging}),
    ))
    assert (code, message) == (
        "ValidationException",
        f"Model validation failed (#/Name: expected maxLength: {NAME_MAX}, actual: {NAME_MAX + 1})",
    ), f"a {NAME_MAX + 1}-character Name gave {(code, message)!r}"

    accepted = cc.create_resource(
        TypeName=SCHEDULE_GROUP,
        DesiredState=json.dumps({"Name": at_limit, "Tags": tagging}),
    )
    ctx.on_cleanup(_remove_group(ctx, cc, at_limit))
    outcome = _await_request(ctx, cc, accepted["ProgressEvent"]["RequestToken"])
    assert outcome["OperationStatus"] == "SUCCESS", f"the {NAME_MAX}-character Name failed: {outcome!r}"
    assert outcome["Identifier"] == at_limit, (
        f"the create answered for an identifier of {len(outcome['Identifier'])} characters"
    )

    state = json.loads(cc.get_resource(TypeName=SCHEDULE_GROUP, Identifier=at_limit)[
        "ResourceDescription"]["Properties"])
    assert state.get("Name") == at_limit, f"the group read back with Name {state.get('Name')!r}"

    names = _listed_names(ctx, cc, at_limit)
    assert past_limit not in names, "the refused over-length Name was created anyway"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
