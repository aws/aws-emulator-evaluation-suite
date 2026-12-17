"""patch-remove-and-add-outcome-follows-document-order."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "patch-remove-and-add-outcome-follows-document-order"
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


def _make(ctx, cc, retention: int) -> str:
    name = ctx.unique_name("sim2real-ccorder-")
    desired = {
        "LogGroupName": name,
        "RetentionInDays": retention,
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }
    token = _token(
        cc.create_resource(TypeName=LOG_GROUP, DesiredState=json.dumps(desired))["ProgressEvent"]
    )
    ctx.on_cleanup(lambda n=name: _drop(cc, n))
    event = _finish(cc, token)
    assert event["OperationStatus"] == "SUCCESS", f"creating {name!r} ended as {event!r}"
    return name


def _patch(cc, name: str, ops: list) -> dict:
    token = _token(
        cc.update_resource(TypeName=LOG_GROUP, Identifier=name, PatchDocument=json.dumps(ops))[
            "ProgressEvent"
        ]
    )
    return _finish(cc, token)


def _model(cc, name: str) -> dict:
    found = cc.get_resource(TypeName=LOG_GROUP, Identifier=name)["ResourceDescription"]
    return json.loads(found["Properties"])


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The same remove and add patch operations, sent in opposite orders, leave opposite states:
    remove-then-add keeps the added retention and add-then-remove leaves none.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-operations-update.html
    """
    cc = ctx.client("cloudcontrol")
    first = _make(ctx, cc, 1)
    second = _make(ctx, cc, 1)

    remove = {"op": "remove", "path": "/RetentionInDays"}
    add = {"op": "add", "path": "/RetentionInDays", "value": 7}

    kept = _patch(cc, first, [remove, add])
    assert kept["OperationStatus"] == "SUCCESS", f"remove-then-add update ended as {kept!r}"
    assert kept["Operation"] == "UPDATE", f"remove-then-add event Operation {kept['Operation']!r}"
    dropped = _patch(cc, second, [add, remove])
    assert dropped["OperationStatus"] == "SUCCESS", f"add-then-remove update ended as {dropped!r}"

    first_model = _model(cc, first)
    assert first_model.get("RetentionInDays") == 7, (
        f"after remove then add, {first!r} reads RetentionInDays "
        f"{first_model.get('RetentionInDays')!r}, expected 7: {first_model!r}"
    )
    second_model = _model(cc, second)
    assert "RetentionInDays" not in second_model, (
        f"after add then remove, {second!r} still reads RetentionInDays "
        f"{second_model['RetentionInDays']!r}: {second_model!r}"
    )
    assert first_model["LogGroupName"] == first and second_model["LogGroupName"] == second, (
        f"models name {first_model['LogGroupName']!r} and {second_model['LogGroupName']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
