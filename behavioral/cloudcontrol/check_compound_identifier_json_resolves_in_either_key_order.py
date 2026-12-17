"""compound-identifier-json-resolves-in-either-key-order."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "compound-identifier-json-resolves-in-either-key-order"
GROUP = "identifiers"
SERVICES = ["cloudcontrol"]

GROUP_TYPE = "AWS::Logs::LogGroup"
STREAM_TYPE = "AWS::Logs::LogStream"
FINISHED = ("SUCCESS", "FAILED", "CANCEL_COMPLETE")


def _settle(cc, token: str) -> dict:
    """Read request ``token`` until it ends; raise after 150 s."""
    stop = time.monotonic() + 150
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] in FINISHED:
            return event
        if time.monotonic() > stop:
            raise AssertionError(f"request still {event['OperationStatus']!r} after 150 s")
        time.sleep(2)


def _remover(cc, type_name: str, ident: str):
    """Delete ``ident`` through Cloud Control; an absent resource counts as removed."""

    def remove() -> None:
        try:
            token = cc.delete_resource(TypeName=type_name, Identifier=ident)["ProgressEvent"][
                "RequestToken"
            ]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        event = _settle(cc, token)
        if event["OperationStatus"] != "SUCCESS" and event.get("ErrorCode") != "NotFound":
            raise AssertionError(f"removing {type_name} ended {event!r}")

    return remove


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A compound primary identifier given as JSON names the resource whatever its key order,
    for GetResource and DeleteResource, while a JSON naming only one of its two parts is refused.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-identifier.html
    """
    cc = ctx.client("cloudcontrol")
    group = ctx.unique_name("sim2real-cc-cmpd-group-")
    stream = ctx.unique_name("sim2real-cc-cmpd-stream-")

    made = _settle(cc, cc.create_resource(
        TypeName=GROUP_TYPE,
        DesiredState=json.dumps({"LogGroupName": group, "RetentionInDays": 1}),
    )["ProgressEvent"]["RequestToken"])
    ctx.on_cleanup(_remover(cc, GROUP_TYPE, group))
    assert made["OperationStatus"] == "SUCCESS", f"the log group create ended {made!r}"

    joined = f"{group}|{stream}"
    created = _settle(cc, cc.create_resource(
        TypeName=STREAM_TYPE,
        DesiredState=json.dumps({"LogGroupName": group, "LogStreamName": stream}),
    )["ProgressEvent"]["RequestToken"])
    ctx.on_cleanup(_remover(cc, STREAM_TYPE, joined))
    assert (created["OperationStatus"], created.get("Identifier")) == ("SUCCESS", joined), (
        f"the stream create ended {created['OperationStatus']!r} with identifier "
        f"{created.get('Identifier')!r}, expected SUCCESS and {joined!r}"
    )

    # Keys deliberately reversed against the schema's primaryIdentifier order.
    reversed_json = json.dumps({"LogStreamName": stream, "LogGroupName": group})
    read = cc.get_resource(TypeName=STREAM_TYPE, Identifier=reversed_json)["ResourceDescription"]
    assert read["Identifier"] == joined, (
        f"the reversed-key JSON read reported identifier {read['Identifier']!r}, expected {joined!r}"
    )
    assert json.loads(read["Properties"]) == {"LogGroupName": group, "LogStreamName": stream}, (
        f"the reversed-key JSON read returned properties {read['Properties']!r}"
    )

    partial = _refusal(lambda: cc.get_resource(
        TypeName=STREAM_TYPE, Identifier=json.dumps({"LogGroupName": group})
    ))
    assert partial == (
        "ValidationException",
        "When specifying the identifier as JSON, you must specify exactly one identifier from "
        "[[/properties/LogGroupName, /properties/LogStreamName]], and no additional properties "
        "can be specified",
    ), f"a JSON identifier naming only the group answered {partial!r}"

    removed = _settle(cc, cc.delete_resource(
        TypeName=STREAM_TYPE, Identifier=reversed_json
    )["ProgressEvent"]["RequestToken"])
    assert (removed["OperationStatus"], removed.get("Identifier")) == ("SUCCESS", joined), (
        f"the reversed-key JSON delete ended {removed['OperationStatus']!r} with identifier "
        f"{removed.get('Identifier')!r}, expected SUCCESS and {joined!r}"
    )

    code, message = _refusal(lambda: cc.get_resource(TypeName=STREAM_TYPE, Identifier=joined))
    pointer_form = json.dumps(
        {"/properties/LogGroupName": group, "/properties/LogStreamName": stream},
        separators=(",", ":"),
    )
    head = (
        f"{STREAM_TYPE} Handler returned status FAILED: Resource of type '{STREAM_TYPE}' with "
        f"identifier '{pointer_form}' was not found. (HandlerErrorCode: NotFound, RequestToken: "
    )
    # Only the trailing request token is unknown to the check.
    assert code == "ResourceNotFoundException" and message.startswith(head) and message.endswith(
        ")"
    ), f"reading the stream after the JSON delete answered {(code, message)!r}"

    still = cc.get_resource(TypeName=GROUP_TYPE, Identifier=group)["ResourceDescription"]
    assert still["Identifier"] == group, (
        f"the parent log group read back as {still['Identifier']!r} after the stream delete"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
