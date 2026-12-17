"""patch-test-of-overwritten-value-rejected-and-nothing-applied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "patch-test-of-overwritten-value-rejected-and-nothing-applied"
GROUP = "patch-semantics"
SERVICES = ["cloudcontrol"]

LOG_GROUP = "AWS::Logs::LogGroup"
DONE = ("SUCCESS", "FAILED", "CANCEL_COMPLETE")
TOKEN = re.compile(r"[-A-Za-z0-9+/=]{1,128}")


def _token(event: dict) -> str:
    """The event's RequestToken, held to the model's RequestToken length and pattern."""
    token = event["RequestToken"]
    assert isinstance(token, str) and TOKEN.fullmatch(token), f"the RequestToken reads {token!r}"
    return token


def _finish(cc, token: str, budget_s: float = 120.0) -> dict:
    """Read the request's ProgressEvent until it reaches a terminal OperationStatus."""
    deadline = time.monotonic() + budget_s
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] in DONE:
            return event
        if time.monotonic() > deadline:
            raise AssertionError(f"request stayed {event['OperationStatus']!r} for {budget_s}s")
        time.sleep(2)


def _drop(cc, name: str) -> None:
    """Delete the log group through Cloud Control; an already absent group counts as deleted."""
    try:
        token = _token(cc.delete_resource(TypeName=LOG_GROUP, Identifier=name)["ProgressEvent"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    event = _finish(cc, token)
    if event["OperationStatus"] == "FAILED" and event.get("ErrorCode") == "NotFound":
        return
    if event["OperationStatus"] != "SUCCESS":
        raise AssertionError(f"deleting log group {name!r} ended as {event!r}")


def _refusal(fn) -> tuple:
    """(Code, Message) of the ClientError ``fn`` raises; an accepted call raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was accepted: {result!r}")


def _retention(cc, name: str):
    found = cc.get_resource(TypeName=LOG_GROUP, Identifier=name)["ResourceDescription"]
    return json.loads(found["Properties"]).get("RetentionInDays")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A test operation is evaluated against the state the earlier operations produced, so testing
    the value a preceding replace overwrote refuses the whole update and applies none of it.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-operations-update.html
    """
    cc = ctx.client("cloudcontrol")
    name = ctx.unique_name("sim2real-cctest-")
    desired = {
        "LogGroupName": name,
        "RetentionInDays": 1,
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }
    token = _token(
        cc.create_resource(TypeName=LOG_GROUP, DesiredState=json.dumps(desired))["ProgressEvent"]
    )
    ctx.on_cleanup(lambda: _drop(cc, name))
    created = _finish(cc, token)
    assert created["OperationStatus"] == "SUCCESS", f"creating {name!r} ended as {created!r}"

    def doc(tested: int) -> str:
        return json.dumps([
            {"op": "replace", "path": "/RetentionInDays", "value": 3},
            {"op": "test", "path": "/RetentionInDays", "value": tested},
            {"op": "replace", "path": "/RetentionInDays", "value": 5},
        ])

    got = _refusal(
        lambda: cc.update_resource(TypeName=LOG_GROUP, Identifier=name, PatchDocument=doc(1))
    )
    assert got == ("ValidationException", "[TEST Operation] value mismatch"), (
        f"testing the overwritten value gave {got!r}"
    )
    assert _retention(cc, name) == 1, (
        f"the refused update still changed RetentionInDays to {_retention(cc, name)!r}, expected 1"
    )

    # The legal neighbour: testing the value the first replace wrote passes, and every op applies.
    accepted = cc.update_resource(TypeName=LOG_GROUP, Identifier=name, PatchDocument=doc(3))
    event = _finish(cc, _token(accepted["ProgressEvent"]))
    assert event["OperationStatus"] == "SUCCESS", f"testing the written value ended as {event!r}"
    assert _retention(cc, name) == 5, (
        f"after the accepted update RetentionInDays reads {_retention(cc, name)!r}, expected 5"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
