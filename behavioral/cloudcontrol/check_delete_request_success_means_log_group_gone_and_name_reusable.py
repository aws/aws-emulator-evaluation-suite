"""delete-request-success-means-log-group-gone-and-name-reusable."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-request-success-means-log-group-gone-and-name-reusable"
GROUP = "request-lifecycle"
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


def _create(cc, name: str) -> dict:
    desired = {
        "LogGroupName": name,
        "RetentionInDays": 3,
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }
    return cc.create_resource(TypeName=LOG_GROUP, DesiredState=json.dumps(desired))["ProgressEvent"]


def _refusal(fn) -> tuple:
    """(Code, Message) of the ClientError ``fn`` raises; a successful call raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call succeeded: {result!r}")


def _assert_not_found(name: str, message: str) -> None:
    """The handler's exact not-found text for ``name``; only its trailing request token is minted."""
    ident = json.dumps({"/properties/LogGroupName": name}, separators=(",", ":"))
    head = (
        f"{LOG_GROUP} Handler returned status FAILED: Resource of type '{LOG_GROUP}' with "
        f"identifier '{ident}' was not found. (HandlerErrorCode: NotFound, RequestToken: "
    )
    assert message.startswith(head) and message.endswith(")"), (
        f"the not-found message reads {message!r}"
    )
    assert re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", message[len(head):-1]), (
        f"the not-found message ends with no request token: {message!r}"
    )


def _listed(cc, name: str) -> bool:
    pages = cc.get_paginator("list_resources").paginate(TypeName=LOG_GROUP)
    return any(d["Identifier"] == name for p in pages for d in p["ResourceDescriptions"])


def _settle_listing(cc, name: str, present: bool, budget_s: float = 60.0) -> None:
    """Poll ListResources until ``name``'s membership equals ``present``; the listing may trail."""
    deadline = time.monotonic() + budget_s
    while True:
        if _listed(cc, name) == present:
            return
        assert time.monotonic() < deadline, (
            f"ListResources membership of {name!r} did not become {present} within {budget_s}s"
        )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A DeleteResource request whose status reaches SUCCESS has removed the log group: reads
    find it absent, a second delete fails, and the same name can be created again.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/getting-started.html
    """
    cc = ctx.client("cloudcontrol")
    name = ctx.unique_name("sim2real-ccdel-")
    started = _create(cc, name)
    ctx.on_cleanup(lambda: _drop(cc, name))
    created = _finish(cc, _token(started))
    assert created["OperationStatus"] == "SUCCESS", f"creating {name!r} ended as {created!r}"
    _settle_listing(cc, name, True)

    deleting = cc.delete_resource(TypeName=LOG_GROUP, Identifier=name)["ProgressEvent"]
    token = _token(deleting)
    done = _finish(cc, token)
    assert (done["OperationStatus"], done["Operation"], done["Identifier"], done["TypeName"]) == (
        "SUCCESS", "DELETE", name, LOG_GROUP
    ), f"the delete request ended as {done!r}"
    assert done["RequestToken"] == token, "the terminal event carries another RequestToken"

    code, message = _refusal(lambda: cc.get_resource(TypeName=LOG_GROUP, Identifier=name))
    assert code == "ResourceNotFoundException", f"reading the deleted group gave {code!r}"
    _assert_not_found(name, message)
    _settle_listing(cc, name, False)

    again = cc.delete_resource(TypeName=LOG_GROUP, Identifier=name)["ProgressEvent"]
    second = _finish(cc, _token(again))
    assert (second["OperationStatus"], second.get("ErrorCode")) == ("FAILED", "NotFound"), (
        f"deleting the already deleted group ended as {second!r}"
    )

    reborn = _create(cc, name)
    recreated = _finish(cc, _token(reborn))
    tokens = {_token(started), token, _token(again), _token(reborn)}
    assert len(tokens) == 4, f"four requests share RequestTokens: {sorted(tokens)!r}"
    assert recreated["OperationStatus"] == "SUCCESS", f"re-creating {name!r} ended as {recreated!r}"
    model = json.loads(
        cc.get_resource(TypeName=LOG_GROUP, Identifier=name)["ResourceDescription"]["Properties"]
    )
    assert (model["LogGroupName"], model.get("RetentionInDays")) == (name, 3), (
        f"the re-created group reads {model!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
