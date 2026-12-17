"""compound-identifier-string-in-reversed-order-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "compound-identifier-string-in-reversed-order-rejected"
GROUP = "identifiers"
SERVICES = ["cloudcontrol"]

GROUP_TYPE = "AWS::Logs::LogGroup"
STREAM_TYPE = "AWS::Logs::LogStream"
ENDED = ("SUCCESS", "FAILED", "CANCEL_COMPLETE")


def _final_event(cc, token: str) -> dict:
    """The ProgressEvent of ``token`` once it leaves PENDING and IN_PROGRESS, within 150 s."""
    limit = time.monotonic() + 150
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] in ENDED:
            return event
        if time.monotonic() > limit:
            raise AssertionError(f"request {event['OperationStatus']!r} for over 150 s")
        time.sleep(2)


def _drop(cc, type_name: str, ident: str):
    """A cleanup deleting ``ident``; NotFound means it is already gone, any other end raises."""

    def drop() -> None:
        try:
            started = cc.delete_resource(TypeName=type_name, Identifier=ident)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        event = _final_event(cc, started["ProgressEvent"]["RequestToken"])
        if event["OperationStatus"] != "SUCCESS" and event.get("ErrorCode") != "NotFound":
            raise AssertionError(f"deleting {type_name} {ident!r} ended {event!r}")

    return drop


def _client_error(fn) -> tuple:
    """(code, message) ``fn`` is refused with; an accepted call fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A compound identifier string is read in primaryIdentifier order, so "stream|group" names no
    resource: GetResource is refused NotFound, the DeleteResource request ends FAILED NotFound and
    the stream survives, while "group|stream" reads and deletes it.
    """
    cc = ctx.client("cloudcontrol")
    group = ctx.unique_name("sim2real-cc-order-group-")
    stream = ctx.unique_name("sim2real-cc-order-stream-")

    group_event = _final_event(cc, cc.create_resource(
        TypeName=GROUP_TYPE,
        DesiredState=json.dumps({"LogGroupName": group, "RetentionInDays": 1}),
    )["ProgressEvent"]["RequestToken"])
    ctx.on_cleanup(_drop(cc, GROUP_TYPE, group))
    assert group_event["OperationStatus"] == "SUCCESS", f"log group create ended {group_event!r}"

    in_order = f"{group}|{stream}"
    backwards = f"{stream}|{group}"
    stream_event = _final_event(cc, cc.create_resource(
        TypeName=STREAM_TYPE,
        DesiredState=json.dumps({"LogGroupName": group, "LogStreamName": stream}),
    )["ProgressEvent"]["RequestToken"])
    ctx.on_cleanup(_drop(cc, STREAM_TYPE, in_order))
    assert stream_event["OperationStatus"] == "SUCCESS", f"log stream create ended {stream_event!r}"
    assert stream_event.get("Identifier") == in_order, (
        f"the stream was reported as {stream_event.get('Identifier')!r}, expected {in_order!r}"
    )

    control = cc.get_resource(TypeName=STREAM_TYPE, Identifier=in_order)["ResourceDescription"]
    assert json.loads(control["Properties"]) == {"LogGroupName": group, "LogStreamName": stream}, (
        f"the in-order read returned {control['Properties']!r}"
    )

    # The first part is taken as the log group name, and no group carries the stream's name.
    code, message = _client_error(
        lambda: cc.get_resource(TypeName=STREAM_TYPE, Identifier=backwards)
    )
    lead = (
        f"{STREAM_TYPE} Handler returned status FAILED: The specified log group does not exist. "
        "(Service: CloudWatchLogs, Status Code: 400, Request ID: "
    )
    assert code == "ResourceNotFoundException" and message.startswith(lead) and message.endswith(
        ")"
    ), f"the reversed-order read answered {(code, message)!r}"

    attempt = cc.delete_resource(TypeName=STREAM_TYPE, Identifier=backwards)["ProgressEvent"]
    assert attempt.get("Identifier") == backwards, (
        f"the reversed-order delete was acknowledged for {attempt.get('Identifier')!r}"
    )
    failed = _final_event(cc, attempt["RequestToken"])
    assert (failed["OperationStatus"], failed.get("ErrorCode")) == ("FAILED", "NotFound"), (
        f"the reversed-order delete ended {failed['OperationStatus']!r} "
        f"with {failed.get('ErrorCode')!r}, expected FAILED and NotFound"
    )

    survived = cc.get_resource(TypeName=STREAM_TYPE, Identifier=in_order)["ResourceDescription"]
    assert survived["Identifier"] == in_order, (
        f"after the refused delete the stream read as {survived['Identifier']!r}"
    )

    done = _final_event(cc, cc.delete_resource(
        TypeName=STREAM_TYPE, Identifier=in_order
    )["ProgressEvent"]["RequestToken"])
    assert done["OperationStatus"] == "SUCCESS", f"the in-order delete ended {done!r}"
    gone = _client_error(lambda: cc.get_resource(TypeName=STREAM_TYPE, Identifier=in_order))
    as_pointers = json.dumps(
        {"/properties/LogGroupName": group, "/properties/LogStreamName": stream},
        separators=(",", ":"),
    )
    opening = (
        f"{STREAM_TYPE} Handler returned status FAILED: Resource of type '{STREAM_TYPE}' with "
        f"identifier '{as_pointers}' was not found. (HandlerErrorCode: NotFound, RequestToken: "
    )
    assert gone[0] == "ResourceNotFoundException" and gone[1].startswith(opening) and gone[
        1
    ].endswith(")"), f"after the in-order delete the stream read answered {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
